#!/usr/bin/env node
// Local practice detector: records real forwarded requests, not a production WAF.
// Its one control is a list of source addresses an operator approved blocking
// in ARTEX (server/practice_block.go): those are answered 403 here.
import { randomUUID } from 'node:crypto';
import { appendFileSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { BlockList, isIP } from 'node:net';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const RULE_ID = 'ftp-access-v1';
const CONTROL_SCOPE = 'practice-forwarding-proxy';
const HEALTH_PATH = '/__artex_health';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// ARTEX 의 로그인 쿠키. 쿠키는 포트를 가리지 않아, 같은 호스트에서 ARTEX 에 로그인한 브라우저가 실습 대상에도
// 보낸다. 대상은 일부러 취약하게 만든 앱이므로 넘기기 전에 지운다(server/session_cookie.go).
const OWN_COOKIE = /^\s*artex_(session(_\d+)?|token)\s*(=|$)/;

function withoutOwnCookies(header) {
  const kept = header.split(';').filter((part) => !OWN_COOKIE.test(part));
  return kept.join(';').trim();
}

const HOP_HEADERS = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'proxy-connection'];

function endToEndHeaders(headers) {
  const result = { ...headers };
  const connection = headers.connection;
  const nominated = typeof connection === 'string' ? connection.split(',') : [];
  for (const name of [...HOP_HEADERS, ...nominated]) delete result[name.trim().toLowerCase()];
  return result;
}

function correlation(req) {
  const values = [];
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    if (req.rawHeaders[i].toLowerCase() === 'x-artex-verification-id') values.push(req.rawHeaders[i + 1]);
  }
  if (values.length === 0) return { correlation_status: 'missing' };
  if (values.length !== 1 || !UUID.test(values[0])) return { correlation_status: 'invalid' };
  return { correlation_status: 'valid', artex_verification_id: values[0].toLowerCase() };
}

// An address as a client or forwarder wrote it: IPv4-mapped IPv6 unwrapped,
// a port or IPv6 brackets dropped. Null for anything that is not an address.
function addressOf(text) {
  let value = text.trim();
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(value);
  if (bracketed) value = bracketed[1];
  else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(value)) value = value.slice(0, value.lastIndexOf(':'));
  if (/^::ffff:/i.test(value) && isIP(value.slice(7)) === 4) value = value.slice(7);
  return isIP(value) ? value : null;
}

const trusts = (list, address) => list.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');

// The container's default gateway, from the kernel route table text
// (/proc/net/route). In the lab every request sent to a port published on the
// host arrives from it.
export function defaultGateway(routes) {
  for (const line of routes.split('\n').slice(1)) {
    const [, destination, gateway, flags] = line.trim().split(/\s+/);
    // RTF_GATEWAY (0x2): the route goes through the gateway named on it.
    if (destination !== '00000000' || !/^[0-9a-f]{8}$/i.test(gateway ?? '') || (Number.parseInt(flags, 16) & 2) === 0) continue;
    const n = Number.parseInt(gateway, 16);
    return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, n >>> 24].join('.');
  }
  return null;
}

// Peers whose X-Forwarded-For is believed: reverse proxies or load balancers in
// front of this one, as addresses or CIDR blocks separated by commas, where
// "gateway" is the container's default gateway. Any other client can write that
// header, so for it the header is recorded but never taken as the source.
// Null when the list is empty: nobody is trusted.
export function trustedProxies(text, { gateway = () => defaultGateway(readFileSync('/proc/net/route', 'utf8')) } = {}) {
  const list = new BlockList();
  let entries = 0;
  for (const raw of (text ?? '').split(',')) {
    const entry = raw.trim();
    if (!entry) continue;
    const [name, bits, extra] = entry.split('/');
    const address = name === 'gateway' && bits === undefined ? gateway() : name;
    if (!address) throw new Error('TRUSTED_PROXIES: the container has no default gateway');
    const family = isIP(address);
    const prefix = Number(bits);
    if (!family || extra !== undefined || (bits !== undefined && (!/^\d{1,3}$/.test(bits) || prefix > (family === 4 ? 32 : 128)))) {
      throw new Error(`TRUSTED_PROXIES: ${entry} is not an address or CIDR block`);
    }
    const type = family === 4 ? 'ipv4' : 'ipv6';
    if (bits === undefined) list.addAddress(address, type);
    else list.addSubnet(address, prefix, type);
    entries++;
  }
  return entries > 0 ? list : null;
}

// The client behind trusted forwarders: X-Forwarded-For read from the right,
// past the forwarders' own addresses. Each forwarder appends the address it
// received the request from, so everything left of the first untrusted entry
// is whatever that client wrote, and is not believed. Null when an entry that
// would be read is not an address: a malformed chain names nobody.
export function forwardedClient(header, list) {
  const hops = header.split(',');
  for (let i = hops.length - 1; i >= 0; i--) {
    const address = addressOf(hops[i]);
    if (!address) return null;
    if (!trusts(list, address)) return address;
  }
  // Every hop is a forwarder: the farthest one is the nearest thing to a client.
  return addressOf(hops[0]);
}

const printable = (value, limit) => {
  const text = value.replace(/[^\x20-\x7e]/g, '?');
  return text.length > limit ? [text.slice(0, limit), true] : [text, false];
};

// Who sent the request: the TCP peer, or, when the peer is a trusted forwarder,
// the client it names in X-Forwarded-For (the peer is then kept as peer_ip).
// The header itself is recorded as forwarded_for whenever a request carries it:
// from an untrusted peer it is only what the client claims, which is worth
// seeing (an address planted to dodge a block or a rate limit), but it never
// replaces the peer. Also a bounded, printable User-Agent.
// The query string IS recorded (see requestPath), but with sensitive parameter
// values redacted, because it routinely carries tokens.
function requester(req, trusted) {
  const result = {};
  const peer = req.socket.remoteAddress ? addressOf(req.socket.remoteAddress) : null;
  if (peer) result.source_ip = peer;
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim() !== '') {
    const [text, truncated] = printable(forwarded, 256);
    result.forwarded_for = text;
    if (truncated) result.forwarded_for_truncated = true;
    const client = peer && trusted && trusts(trusted, peer) ? forwardedClient(forwarded, trusted) : null;
    if (client) {
      result.source_ip = client;
      result.peer_ip = peer;
    }
  }
  const agent = req.headers['user-agent'];
  if (typeof agent === 'string' && agent !== '') {
    const [text, truncated] = printable(agent, 256);
    result.user_agent = text;
    if (truncated) result.user_agent_truncated = true;
  }
  // The destination host the client addressed (the request's Host header). A
  // finding-scoped investigation filters on this field to find traffic aimed at
  // a target, so without it the proxy's records are invisible to that search.
  // Attacker-controlled, so bounded and printable like the User-Agent.
  const host = req.headers['host'];
  if (typeof host === 'string' && host !== '') {
    const [text, truncated] = printable(host, 256);
    result.target = text;
    if (truncated) result.target_truncated = true;
  }
  return result;
}

// Query-parameter names whose VALUE is redacted before logging. The name is kept,
// so an attack payload in q=/search=/id= stays visible, but a token the client put
// in the URL (token=, password=, sessionId=, code=, ...) never reaches the journal.
const SENSITIVE_PARAM = /token|password|passwd|pwd|secret|api[_-]?key|(^|_)key$|auth|session|sid|jwt|otp|signature|(^|_)sig$|code/i;
// More names that carry a secret in a query or a JSON body. The practice target changes a
// password with a GET request: ?current=…&new=…&repeat=….
const SECRET_FIELD = /^(new|repeat|current|old|confirm|pin|cvv|cvc)$|pass|card|answer|pw$/i;

function isSecret(name) {
  return SENSITIVE_PARAM.test(name) || SECRET_FIELD.test(name);
}

function sanitizeQuery(search) {
  // `search` includes the leading '?'; values are decoded, then re-joined so attack
  // payloads read naturally (q=' or 1=1) while sensitive values become ***.
  const parts = [];
  for (const [name, value] of new URLSearchParams(search)) {
    parts.push(`${name}=${isSecret(name) ? '***' : value}`);
  }
  return parts.join('&');
}

// Request bodies are recorded only in part. Two fields where well-known attacks on
// the practice target travel are always kept: the login email (SQL injection) and
// the feedback comment (stored script). Any other top-level string field of a JSON
// body is kept only when its value looks like an attack (SUSPICIOUS), so a payload
// is visible to the SIEM rules wherever it is sent while names, addresses and
// answers people type are not. A field that carries a secret is never kept,
// whatever its value: the password change sends the new password as new/repeat.
// Kept as name=value joined by & like the query string. Nested values are not
// looked at, and a body over BODY_LIMIT is not read.
const RECORDED_FIELDS = new Map([
  ['POST /rest/user/login', ['email']],
  ['POST /api/Feedbacks', ['comment']],
]);
// Every pattern the injection rules look for in body_fields has one
// of these; the test checks it against the example events of the rules.
export const SUSPICIOUS = /[<>'"`(=;%\\]|\/\*|javascript:|document\.cookie|\b(union|information_schema)\b|\border\W+by\b|\bwaitfor\b|\$\{|\{\{|\b(ldaps?|rmi):\/\//i;
const BODY_LIMIT = 16 * 1024;
const BODY_FIELD_MAX = 32;

function isJSON(contentType) {
  return /^application\/json\b/i.test(contentType ?? '');
}

function jsonBody(raw) {
  try {
    const body = JSON.parse(raw.toString('utf8'));
    return body && typeof body === 'object' && !Array.isArray(body) ? body : null;
  } catch { return null; }
}

function bodyFields(method, path, body) {
  const always = RECORDED_FIELDS.get(`${method} ${path.replace(/\/+$/, '')}`) ?? [];
  const parts = [];
  const keep = (name) => parts.push(`${printable(name, 64)[0]}=${printable(String(body[name]), 512)[0]}`);
  for (const name of always) {
    if (typeof body[name] === 'string' || typeof body[name] === 'number') keep(name);
  }
  for (const [name, value] of Object.entries(body)) {
    if (parts.length >= BODY_FIELD_MAX) break;
    if (always.includes(name) || typeof value !== 'string') continue;
    if (isSecret(name) || !SUSPICIOUS.test(value)) continue;
    keep(name);
  }
  return parts.length ? parts.join('&') : null;
}

// The account a login names, so the SIEM can count failures by account: only
// a value that looks like an email address, in lower case so that one account
// is counted once however it was typed. An injection in the email field is not an
// account; it stays in body_fields. Read from the body itself, so that extra
// fields in the request cannot hide the account from the count.
const ACCOUNT = /^[\w.+-]{1,128}@[\w.-]{1,126}$/;

function loginAccount(path, body) {
  if (path.replace(/\/+$/, '') !== '/rest/user/login' || typeof body?.email !== 'string') return null;
  const email = body.email.trim().toLowerCase();
  return ACCOUNT.test(email) ? email : null;
}

function requestPath(target) {
  if (!target?.startsWith('/')) return { path: '', invalid_path: true, matches: false };
  try {
    // Concatenation preserves a leading // as a path, never as a new upstream host.
    const url = new URL(`http://practice.invalid${target}`);
    const decoded = decodeURIComponent(url.pathname);
    const query = sanitizeQuery(url.search);
    return {
      path: decoded.slice(0, 2048),
      ...(decoded.length > 2048 ? { path_truncated: true } : {}),
      ...(query ? { query: query.slice(0, 2048) } : {}),
      ...(query.length > 2048 ? { query_truncated: true } : {}),
      matches: decoded === '/ftp' || decoded.startsWith('/ftp/'),
    };
  } catch {
    return { path: target.split('?')[0].slice(0, 2048), invalid_path: true, matches: false };
  }
}

// Approved blocks, as ARTEX writes them: {"blocks": [{"id", "ip", "until"}]}.
// An entry stops at its own end even if the file is not rewritten.
export const BLOCKLIST_LIMIT = 1024;
const BLOCKLIST_MAX_BYTES = 256 * 1024;

export function parseBlocklist(text) {
  const data = JSON.parse(text);
  if (!Array.isArray(data?.blocks)) throw new Error('blocks must be a list');
  if (data.blocks.length > BLOCKLIST_LIMIT) throw new Error(`more than ${BLOCKLIST_LIMIT} blocks`);
  const blocks = new Map();
  for (const entry of data.blocks) {
    const ip = typeof entry?.ip === 'string' ? addressOf(entry.ip) : null;
    const until = typeof entry?.until === 'string' ? Date.parse(entry.until) : Number.NaN;
    if (!Number.isSafeInteger(entry?.id) || entry.id <= 0 || !ip || !Number.isFinite(until)) {
      throw new Error('a block needs a positive id, an address and an end time');
    }
    blocks.set(ip, { id: entry.id, until });
  }
  return blocks;
}

// The list in force, re-read when the file changes. A missing file is an
// empty list; a file that cannot be read or parsed leaves the last good list
// in force and is reported until it changes. since is when this process
// first enforced an entry: from then on its address cannot get through.
export function createBlocklist(file, { pollMs = 2000 } = {}) {
  let blocks = new Map();
  let stamp = null;
  let loadedAt = null;
  let error = null;
  function load() {
    let info;
    try {
      info = statSync(file);
    } catch (e) {
      if (e.code === 'ENOENT') {
        if (stamp !== 'missing') {
          blocks = new Map();
          stamp = 'missing';
          loadedAt = new Date().toISOString();
          error = null;
        }
      } else {
        error = 'BLOCKLIST_UNREADABLE';
      }
      return;
    }
    const next = `${info.ino}:${info.size}:${info.mtimeMs}`;
    if (next === stamp) return;
    stamp = next;
    try {
      if (info.size > BLOCKLIST_MAX_BYTES) throw new Error('too large');
      const parsed = parseBlocklist(readFileSync(file, 'utf8'));
      const at = new Date().toISOString();
      for (const [ip, block] of parsed) {
        const old = blocks.get(ip);
        block.since = old?.id === block.id ? old.since : at;
      }
      blocks = parsed;
      loadedAt = at;
      error = null;
    } catch {
      error = 'BLOCKLIST_INVALID';
    }
  }
  load();
  const timer = setInterval(load, pollMs);
  timer.unref();
  const active = (now) => [...blocks.values()].filter((b) => b.until > now);
  return {
    load,
    match(ip, now = Date.now()) {
      const block = ip ? blocks.get(ip) : undefined;
      return block && block.until > now ? block : null;
    },
    status(now = Date.now()) {
      return {
        loaded_at: loadedAt,
        blocks: active(now).map((b) => ({ id: b.id, since: b.since })),
        ...(error ? { error } : {}),
      };
    },
    close() { clearInterval(timer); },
  };
}

const BLOCKED_BODY = 'Blocked by the local practice policy.\n';

export function createPracticeProxy({
  logDir,
  upstream = 'http://juice-shop-origin:3000',
  heartbeatMs = 5000,
  maxLogBytes = 32 * 1024 * 1024,
  upstreamTimeoutMs = 30000,
  trustedProxies: trusted = null, // a BlockList from trustedProxies(), or null
  blocklist = null, // from createBlocklist(), or null: nothing is blocked
  gateway = null, // the container's default gateway, reported so a block on it can be warned about
} = {}) {
  if (!logDir) throw new Error('logDir is required');
  const target = new URL(upstream);
  if (target.protocol !== 'http:' || target.username || target.password || target.pathname !== '/') {
    throw new Error('upstream must be an HTTP origin');
  }
  if (!Number.isSafeInteger(maxLogBytes) || maxLogBytes < 1) throw new Error('invalid maxLogBytes');
  const directory = resolve(logDir);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const files = { audit: 'audit.jsonl', alert: 'alerts.jsonl', metadata: 'metadata.jsonl' };
  for (const name of Object.values(files)) appendFileSync(resolve(directory, name), '', { mode: 0o600 });
  const instanceId = randomUUID();
  let startedAt = null;
  let healthy = true;
  let failureCode = null;
  let heartbeat;
  let closing = false;
  let closePromise;

  // A full log is rotated, not treated as a failure: the current file becomes
  // <name>.1 (replacing the previous .1) and a new file starts. Each kind keeps at
  // most two files, so disk use stays bounded while the proxy keeps running.
  // A rotated journal starts with a `continued` record carrying the triggering
  // record's timestamp, so every journal file names its instance by itself and
  // scripts/practice-export-evidence.py can follow coverage across the rotation.
  function rotate(kind, path, at) {
    renameSync(path, `${path}.1`);
    const head = kind === 'metadata' ? `${JSON.stringify(journal('continued', at))}\n` : '';
    writeFileSync(path, head, { mode: 0o600, flag: 'wx' });
  }

  function append(kind, record) {
    const path = resolve(directory, files[kind]);
    const line = `${JSON.stringify(record)}\n`;
    const limit = kind === 'metadata' ? Math.min(maxLogBytes, 8 * 1024 * 1024) : maxLogBytes;
    const bytes = Buffer.byteLength(line);
    if (bytes > limit) {
      const error = new Error('evidence record exceeds the log size limit');
      error.code = 'LOG_SIZE_LIMIT';
      throw error;
    }
    if (statSync(path).size + bytes > limit) rotate(kind, path, record.timestamp);
    appendFileSync(path, line, { mode: 0o600 });
  }

  function journal(event, at) {
    return {
      timestamp: at, event, instance_id: instanceId,
      scope: 'local-practice-detector', rule_id: RULE_ID, healthy,
      ...(event === 'continued' ? { process_started_at: startedAt } : {}),
      ...(failureCode ? { failure_code: failureCode } : {}),
    };
  }

  function metadata(event, at = new Date().toISOString()) {
    append('metadata', journal(event, at));
  }

  function failEvidence(error) {
    if (!healthy) return;
    healthy = false;
    failureCode = /^[A-Z0-9_]{1,40}$/.test(error?.code ?? '') ? error.code : 'EVIDENCE_WRITE_ERROR';
    clearInterval(heartbeat);
    try { metadata('evidence_write_failed'); } catch { /* Missing heartbeats also invalidate coverage. */ }
    process.stderr.write(`practice detector evidence failure: ${failureCode}\n`);
  }

  function health() {
    return {
      service: 'artex-practice-audit-proxy', healthy, instance_id: instanceId,
      started_at: startedAt, observed_at: new Date().toISOString(), rule_id: RULE_ID,
      control_scope: CONTROL_SCOPE,
      ...(failureCode ? { failure_code: failureCode } : {}),
      ...(gateway ? { gateway } : {}),
      ...(blocklist ? { blocklist: blocklist.status() } : {}),
    };
  }

  // One upstream connection per request. A kept-alive connection hides an
  // upstream that announces more bytes than it sends (Juice Shop's /ftp listing
  // does): nothing closes, so the client waits out the upstream's idle timeout.
  // With "Connection: close" the upstream ends the connection after its body
  // and the short response is seen, and passed on, at once.
  const upstreamAgent = new http.Agent({ keepAlive: false });
  const server = http.createServer({ maxHeaderSize: 16 * 1024 }, (req, res) => {
    if (req.url?.split('?')[0] === HEALTH_PATH) {
      res.writeHead(healthy && !closing ? 200 : 503, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(health()));
      return;
    }
    if (!healthy || closing) {
      res.writeHead(503, { 'content-type': 'text/plain', 'connection': 'close' });
      res.end('Practice evidence collection is unavailable.\n');
      return;
    }

    const receivedAt = new Date().toISOString();
    const path = requestPath(req.url);
    const match = path.matches;
    delete path.matches;
    const fields = { ...correlation(req), ...requester(req, trusted), method: req.method, ...path };
    const wantBody = !path.invalid_path && isJSON(req.headers['content-type']);
    const bodyChunks = [];
    let bodySize = 0;
    if (wantBody) {
      req.on('data', (chunk) => {
        bodySize += chunk.length;
        if (bodySize <= BODY_LIMIT) bodyChunks.push(chunk);
      });
    }
    let recorded = false;
    let upstreamComplete = false;
    let upstreamStatus = null;
    // Bytes of the upstream's response body passed on: with the status, how
    // the SIEM tells a refused attack from one answered with data.
    let responseBytes = 0;
    let transportError = null;
    let shortBody = null;
    let outgoing;
    // An approved block on the source address: answered here, never forwarded.
    const blocked = blocklist?.match(fields.source_ip) ?? null;

    function record() {
      if (recorded) return;
      recorded = true;
      const forwarded = upstreamComplete && res.writableFinished && transportError === null;
      const json = wantBody && bodySize > 0 && bodySize <= BODY_LIMIT ? jsonBody(Buffer.concat(bodyChunks)) : null;
      const body = json && bodyFields(req.method, fields.path, json);
      const account = loginAccount(fields.path, json);
      const refused = blocked !== null && res.writableFinished && transportError === null;
      let action = forwarded ? 'allowed' : 'unknown';
      let observed = forwarded ? 'proxy_response' : 'proxy_error';
      if (refused) [action, observed] = ['blocked', 'proxy_block'];
      const audit = {
        id: randomUUID(), timestamp: new Date().toISOString(), received_at: receivedAt,
        instance_id: instanceId, event_kind: 'audit', control_scope: CONTROL_SCOPE,
        observed_from: observed,
        ...fields,
        ...(body ? { body_fields: body.slice(0, 2048) } : {}),
        ...(account ? { user: account } : {}),
        ...(wantBody && bodySize > BODY_LIMIT ? { body_too_large: true } : {}),
        status: upstreamStatus, ...(upstreamStatus === null ? {} : { response_bytes: responseBytes }),
        ...(refused ? { status: 403, response_bytes: Buffer.byteLength(BLOCKED_BODY), block_id: blocked.id } : {}),
        action,
        ...(transportError ? { transport_error: transportError } : {}),
        ...(shortBody ?? {}),
      };
      try {
        append('audit', audit);
        if (match) append('alert', {
          ...audit, id: randomUUID(), event_kind: 'alert', audit_event_id: audit.id,
          rule_id: RULE_ID, severity: 'low',
          message: 'Real request matched the local practice /ftp path rule.',
        });
      } catch (error) { failEvidence(error); }
    }

    res.once('finish', record);
    res.once('close', () => {
      if (!res.writableFinished) {
        transportError ??= 'client_aborted';
        outgoing?.destroy();
      }
      record();
    });
    req.once('aborted', () => {
      transportError ??= 'client_aborted';
      outgoing?.destroy();
      res.destroy();
      record();
    });

    if (blocked) {
      req.resume();
      res.writeHead(403, { 'content-type': 'text/plain', 'cache-control': 'no-store', 'connection': 'close' });
      res.end(BLOCKED_BODY);
      return;
    }

    if (path.invalid_path) {
      transportError = 'invalid_request_path';
      req.resume();
      res.writeHead(400, { 'content-type': 'text/plain' });
      res.end('Invalid request path.\n');
      return;
    }

    const headers = endToEndHeaders(req.headers);
    headers.host = target.host;
    if (headers.cookie) headers.cookie = withoutOwnCookies(headers.cookie);
    if (!headers.cookie) delete headers.cookie;
    // Explicit origin fields keep all traffic on the configured local upstream.
    outgoing = http.request({
      hostname: target.hostname, port: target.port || 80, method: req.method,
      path: req.url, headers, agent: upstreamAgent,
    }, (response) => {
      upstreamStatus = response.statusCode;
      const declared = Number(response.headers['content-length']);
      let received = 0;
      response.on('data', (chunk) => { received += chunk.length; responseBytes = received; });
      response.once('end', () => { upstreamComplete = response.complete; });
      response.once('error', () => {
        // The upstream closed after sending fewer bytes than it announced. That is
        // the upstream's own doing (Juice Shop's /ftp listing does it every time),
        // not a failure on the way: say so, with both numbers, instead of a bare error.
        if (Number.isSafeInteger(declared) && received < declared) {
          transportError = 'upstream_short_body';
          shortBody = { upstream_declared_bytes: declared, upstream_received_bytes: received };
        } else {
          transportError = 'upstream_response_error';
        }
        res.destroy();
        record();
      });
      res.writeHead(response.statusCode, endToEndHeaders(response.headers));
      response.pipe(res);
    });
    outgoing.setTimeout(upstreamTimeoutMs, () => {
      transportError = 'upstream_timeout';
      outgoing.destroy();
    });
    outgoing.once('error', () => {
      transportError ??= 'upstream_connection_error';
      if (res.destroyed) { record(); return; }
      if (res.headersSent) { res.destroy(); record(); return; }
      req.resume();
      res.writeHead(502, { 'content-type': 'text/plain' });
      res.end('Local practice upstream unavailable.\n');
    });
    req.pipe(outgoing);
  });
  server.requestTimeout = 60000;
  server.headersTimeout = 15000;

  return {
    server, health,
    async listen(port = 3000, host = '0.0.0.0') {
      await new Promise((accept, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => { server.off('error', reject); accept(); });
      });
      startedAt = new Date().toISOString();
      try { metadata('started', startedAt); } catch (error) { failEvidence(error); }
      if (healthy) {
        heartbeat = setInterval(() => {
          try { metadata('heartbeat'); } catch (error) { failEvidence(error); }
        }, heartbeatMs);
        heartbeat.unref();
      }
      return server.address();
    },
    close() {
      closePromise ??= (async () => {
        closing = true;
        await new Promise((accept) => {
          const deadline = setTimeout(() => server.closeAllConnections(), 5000);
          deadline.unref();
          server.close(() => { clearTimeout(deadline); accept(); });
        });
        clearInterval(heartbeat);
        blocklist?.close();
        try { metadata('stopped'); } catch (error) { failEvidence(error); }
      })();
      return closePromise;
    },
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  // MAX_LOG_BYTES overrides the per-file size at which a log is rotated (default 32 MiB).
  // TRUSTED_PROXIES names the forwarders whose X-Forwarded-For is believed (see trustedProxies).
  // BLOCKLIST_FILE is the approved block list ARTEX writes; unset, nothing is blocked.
  const maxLogBytes = Number(process.env.MAX_LOG_BYTES || 0);
  const trusted = trustedProxies(process.env.TRUSTED_PROXIES);
  let gateway = null;
  try { gateway = defaultGateway(readFileSync('/proc/net/route', 'utf8')); } catch { /* not Linux */ }
  const blocklist = process.env.BLOCKLIST_FILE ? createBlocklist(process.env.BLOCKLIST_FILE) : null;
  const proxy = createPracticeProxy({
    logDir: process.env.LOG_DIR || '/logs',
    ...(maxLogBytes > 0 ? { maxLogBytes } : {}),
    trustedProxies: trusted,
    blocklist,
    gateway,
  });
  await proxy.listen();
  process.stdout.write(`Local practice detector listening on 3000; rule ${RULE_ID}.\n`);
  process.stdout.write(trusted
    ? `Trusting X-Forwarded-For from: ${trusted.rules.join('; ')}.\n`
    : 'Trusting no X-Forwarded-For: the source is the TCP peer.\n');
  process.stdout.write(blocklist
    ? `Blocking the approved addresses in ${process.env.BLOCKLIST_FILE}.\n`
    : 'No block list: every request is forwarded.\n');
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.once(signal, async () => { await proxy.close(); process.exit(proxy.health().healthy ? 0 : 1); });
  }
}
