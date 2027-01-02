import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import {
  SUSPICIOUS, createBlocklist, createPracticeProxy, defaultGateway, forwardedClient, parseBlocklist, trustedProxies,
} from './practice-audit-proxy.mjs';

const UUID = '11111111-2222-4333-8444-555555555555';
const rows = (dir, name) => readFileSync(join(dir, name), 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse);

async function fixture(t, handler = (_req, res) => res.end('origin'), options = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'artex-practice-proxy-'));
  const origin = http.createServer(handler);
  await new Promise((done) => origin.listen(0, '127.0.0.1', done));
  const proxy = createPracticeProxy({ logDir: dir, upstream: `http://127.0.0.1:${origin.address().port}`, ...options });
  const address = await proxy.listen(0, '127.0.0.1');
  t.after(async () => {
    await proxy.close();
    origin.closeAllConnections();
    await new Promise((done) => origin.close(done));
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, origin, proxy, port: address.port };
}

function request(port, path, { headers = {}, method = 'GET', chunks = [] } = {}) {
  return new Promise((accept, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.once('end', () => accept({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      res.once('error', reject);
    });
    req.once('error', reject);
    for (const chunk of chunks) req.write(chunk);
    req.end();
  });
}

test('real /ftp paths create independently identified audit and alert; lookalikes do not', async (t) => {
  const f = await fixture(t);
  for (const path of ['/ftp', '/ftp/readme.txt?token=do-not-log', '/f%74p', '/ftp%2Ffile']) {
    assert.equal((await request(f.port, path, { headers: { 'X-ARTEX-Verification-ID': UUID } })).status, 200);
  }
  for (const path of ['/api/ftp', '/ftproxy', '/FTP', '//other.invalid/ftp', '/']) await request(f.port, path);
  const audit = rows(f.dir, 'audit.jsonl');
  const alerts = rows(f.dir, 'alerts.jsonl');
  assert.equal(audit.length, 9);
  assert.equal(alerts.length, 4);
  for (let i = 0; i < 4; i++) {
    assert.equal(audit[i].action, 'allowed');
    assert.equal(audit[i].artex_verification_id, UUID);
    assert.equal(alerts[i].artex_verification_id, UUID);
    assert.equal(alerts[i].audit_event_id, audit[i].id);
    assert.notEqual(alerts[i].id, audit[i].id);
    assert.equal(alerts[i].rule_id, 'ftp-access-v1');
    assert.equal(alerts[i].event_kind, 'alert');
    assert.equal(alerts[i].control_scope, 'practice-forwarding-proxy');
  }
  assert.equal(readFileSync(join(f.dir, 'audit.jsonl'), 'utf8').includes('do-not-log'), false);
});

test('query string is recorded (attack payload kept) with sensitive parameter values redacted', async (t) => {
  const f = await fixture(t);
  // q= carries a SQL-injection payload (percent-encoded on the wire); token= is sensitive.
  await request(f.port, '/rest/products/search?q=%27%20or%201%3D1--&token=do-not-log-token');
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].path, '/rest/products/search');
  assert.equal(audit[0].query.includes("q=' or 1=1--"), true);
  assert.equal(audit[0].query.includes('token=***'), true);
  assert.equal(readFileSync(join(f.dir, 'audit.jsonl'), 'utf8').includes('do-not-log-token'), false);
});

test('a password change sent in the address is redacted; ordinary parameters are not', async (t) => {
  const f = await fixture(t);
  // Juice Shop changes a password with a GET request that carries both passwords in the address.
  await request(f.port, '/rest/user/change-password?current=do-not-log-old&new=do-not-log&repeat=do-not-log');
  await request(f.port, '/login?loginPw=do-not-log&pw=do-not-log&pass=do-not-log&pin=do-not-log&cvv=do-not-log');
  await request(f.port, "/rest/products/search?q=' or 1=1--&currentPage=2&newest=1".replaceAll(' ', '%20'));
  assert.deepEqual(rows(f.dir, 'audit.jsonl').map((row) => row.query), [
    'current=***&new=***&repeat=***', 'loginPw=***&pw=***&pass=***&pin=***&cvv=***', "q=' or 1=1--&currentPage=2&newest=1",
  ]);
  assert.equal(readFileSync(join(f.dir, 'audit.jsonl'), 'utf8').includes('do-not-log'), false);
});

test('named fields of a login or feedback JSON body are recorded; the password and ordinary bodies are not', async (t) => {
  const bodies = [];
  const f = await fixture(t, (req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => { bodies.push(Buffer.concat(chunks).toString()); res.end('ok'); });
  });
  const json = { 'content-type': 'application/json' };
  const login = JSON.stringify({ email: "' or 1=1--", password: 'do-not-log-password' });
  await request(f.port, '/rest/user/login', { method: 'POST', headers: json, chunks: [login.slice(0, 10), login.slice(10)] });
  // The Juice Shop UI posts feedback with a trailing slash.
  const feedback = JSON.stringify({ comment: '<iframe src="javascript:alert(`xss`)">', rating: 1, captcha: '12' });
  await request(f.port, '/api/Feedbacks/', { method: 'POST', headers: { 'content-type': 'application/json; charset=utf-8' }, chunks: [feedback] });
  await request(f.port, '/rest/user/login', { method: 'POST', headers: { 'content-type': 'text/plain' }, chunks: [login] });
  await request(f.port, '/rest/user/login', { method: 'POST', headers: json, chunks: ['{"email": "broken'] });
  await request(f.port, '/api/Users', { method: 'POST', headers: json, chunks: [JSON.stringify({ email: 'x@y.z', password: 'do-not-log-password' })] });
  const large = JSON.stringify({ email: 'a@b.c', padding: 'x'.repeat(20 * 1024) });
  await request(f.port, '/rest/user/login', { method: 'POST', headers: json, chunks: [large] });
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 6);
  assert.equal(audit[0].body_fields, "email=' or 1=1--");
  assert.equal(audit[1].body_fields, 'comment=<iframe src="javascript:alert(`xss`)">');
  assert.deepEqual(audit.slice(2).map((row) => row.body_fields), [undefined, undefined, undefined, undefined]);
  assert.equal(audit[5].body_too_large, true);
  assert.equal(audit[0].body_too_large, undefined);
  assert.equal(readFileSync(join(f.dir, 'audit.jsonl'), 'utf8').includes('do-not-log-password'), false);
  // The body is passed on unchanged whether or not its fields are recorded.
  assert.deepEqual(bodies, [login, feedback, login, '{"email": "broken', JSON.stringify({ email: 'x@y.z', password: 'do-not-log-password' }), large]);
});

test('an attack in any other JSON field is recorded; what people type and any secret is not', async (t) => {
  const f = await fixture(t);
  const headers = { 'content-type': 'application/json' };
  const post = (path, body) => request(f.port, path, { method: 'POST', headers, chunks: [JSON.stringify(body)] });
  await post('/api/Users', { email: '<script>alert(1)</script>', username: 'plain name', password: '<do-not-log>', securityAnswer: "do-not-log's" });
  // A password reset carries the new password as new/repeat and the answer to a security question.
  await post('/rest/user/reset-password', { email: 'jim@juice-sh.op', answer: "do-not-log'", new: 'do-not-log=1', repeat: 'do-not-log=1' });
  await post('/api/Cards', { fullName: "O'Neil", cardNum: "do-not-log'", nested: { note: '<do-not-log>' } });
  await post('/api/Complaints', { message: 'my order is late', count: 3 });
  await post('/rest/user/login', { note: '<b>', email: 'jim@juice-sh.op', password: 'do-not-log' });
  const audit = rows(f.dir, 'audit.jsonl');
  assert.deepEqual(audit.map((row) => row.body_fields), [
    'email=<script>alert(1)</script>', undefined, "fullName=O'Neil", undefined, 'email=jim@juice-sh.op&note=<b>',
  ]);
  // An extra field cannot hide the account from the count of failed logins.
  assert.equal(audit[4].user, 'jim@juice-sh.op');
  assert.equal(readFileSync(join(f.dir, 'audit.jsonl'), 'utf8').includes('do-not-log'), false);
});

test('every example attack of the injection rules looks suspicious in a body field', () => {
  for (const rule of ['sql_injection', 'xss_attempt', 'template_injection', 'jndi_injection', 'java_code_injection']) {
    const events = JSON.parse(readFileSync(new URL(`../lab/practice-opensearch/tests/rule-events/${rule}.json`, import.meta.url), 'utf8'));
    // From the first value on, or all of it where the attack stands in the name already.
    const values = events.positive.map((e) => e.body_fields ?? e.query).filter(Boolean).map((v) => v.slice(v.split('&')[0].indexOf('=') + 1));
    assert.ok(values.length > 3, `${rule} has examples`);
    for (const value of values) assert.ok(SUSPICIOUS.test(value), `${rule}: ${value}`);
  }
});

test('a login names its account; an injection, another path and an unread body do not', async (t) => {
  const f = await fixture(t);
  const headers = { 'content-type': 'application/json' };
  const post = (path, body) => request(f.port, path, { method: 'POST', headers, chunks: [JSON.stringify(body)] });
  await post('/rest/user/login', { email: ' Jim@Juice-SH.op ', password: 'do-not-log-password' });
  await post('/rest/user/login/', { email: 'j.o+tag@example.com', password: 'do-not-log-password' });
  for (const email of ["' or 1=1--", "admin@juice-sh.op'--", 'a@b.c&user=x', 'admin', '', `${'a'.repeat(200)}@b.c`]) {
    await post('/rest/user/login', { email, password: 'do-not-log-password' });
  }
  await post('/rest/user/login', { email: 7, password: 'do-not-log-password' });
  await post('/api/Feedbacks', { comment: 'email=jim@juice-sh.op' });
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 10);
  assert.deepEqual(audit.map((row) => row.user), ['jim@juice-sh.op', 'j.o+tag@example.com', ...Array(8).fill(undefined)]);
  // What was typed is kept as it was, and the password is not.
  assert.equal(audit[0].body_fields, 'email= Jim@Juice-SH.op ');
  assert.equal(audit[3].body_fields, "email=admin@juice-sh.op'--");
  assert.equal(readFileSync(join(f.dir, 'audit.jsonl'), 'utf8').includes('do-not-log-password'), false);
});

test('health is not audit evidence; invalid and duplicate UUID headers cannot acquire correlation', async (t) => {
  const seen = [];
  const f = await fixture(t, (req, res) => { seen.push(req.headers['x-artex-verification-id']); res.end(); });
  const health = await request(f.port, '/__artex_health');
  assert.equal(health.status, 200);
  assert.equal(JSON.parse(health.body).healthy, true);
  assert.equal(rows(f.dir, 'audit.jsonl').length, 0);
  await request(f.port, '/ftp', { headers: { 'X-ARTEX-Verification-ID': UUID } });
  await request(f.port, '/ftp', { headers: { 'X-ARTEX-Verification-ID': 'not-a-uuid' } });
  await request(f.port, '/ftp', { headers: { 'X-ARTEX-Verification-ID': [UUID, UUID] } });
  await request(f.port, '/ftp');
  assert.equal(seen[0], UUID);
  const audit = rows(f.dir, 'audit.jsonl');
  assert.deepEqual(audit.map((r) => r.correlation_status), ['valid', 'invalid', 'invalid', 'missing']);
  for (const row of audit.slice(1)) assert.equal(Object.hasOwn(row, 'artex_verification_id'), false);
  assert.equal(rows(f.dir, 'alerts.jsonl').length, 4);
});

test('forwards binary request and response streams without recording bodies or credentials', async (t) => {
  const payload = Buffer.from([0, 1, 255, 128, 42]);
  let originHeaders;
  let originBody;
  const f = await fixture(t, (req, res) => {
    originHeaders = req.headers;
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      originBody = Buffer.concat(chunks);
      res.writeHead(201, { 'content-type': 'application/octet-stream', 'connection': 'x-local', 'x-local': 'remove', 'x-origin': 'keep' });
      res.end(originBody);
    });
  });
  const response = await request(f.port, '/api/item', { method: 'POST', chunks: [payload.subarray(0, 2), payload.subarray(2)], headers: {
    cookie: 'secret-cookie', authorization: 'Bearer secret-token', connection: 'x-remove', 'x-remove': 'remove', 'x-keep': 'keep',
  } });
  assert.equal(response.status, 201);
  assert.deepEqual(response.body, payload);
  assert.deepEqual(originBody, payload);
  assert.equal(originHeaders['x-remove'], undefined);
  assert.equal(originHeaders['x-keep'], 'keep');
  assert.equal(originHeaders.cookie, 'secret-cookie');
  assert.equal(response.headers['x-local'], undefined);
  assert.equal(response.headers['x-origin'], 'keep');
  assert.equal(/secret-cookie|secret-token|authorization|cookie/.test(readFileSync(join(f.dir, 'audit.jsonl'), 'utf8')), false);
  // The response body's size is recorded, never its content.
  assert.equal(rows(f.dir, 'audit.jsonl')[0].response_bytes, payload.length);
});

// Cookies ignore the port: a browser signed in to ARTEX on localhost sends that login here too.
test("ARTEX's own login never reaches the practice target", async (t) => {
  const seen = [];
  const f = await fixture(t, (req, res) => { seen.push(req.headers.cookie); res.end('origin'); });
  for (const cookie of [
    'language=ko; artex_session_8787=aaa.bbb.ccc; token=target-login', 'artex_session=aaa.bbb.ccc', 'artex_token=aaa.bbb.ccc; language=ko',
    'my_artex_session=kept',
  ]) await request(f.port, '/api/Products', { headers: { cookie } });
  assert.deepEqual(seen, ['language=ko; token=target-login', undefined, 'language=ko', 'my_artex_session=kept']);
});

test('an upstream 403 means this proxy forwarded, never proves a security block', async (t) => {
  const f = await fixture(t, (_req, res) => { res.writeHead(403); res.end('origin refused'); });
  assert.equal((await request(f.port, '/ftp')).status, 403);
  const audit = rows(f.dir, 'audit.jsonl')[0];
  assert.equal(audit.status, 403);
  assert.equal(audit.response_bytes, 'origin refused'.length);
  assert.equal(audit.action, 'allowed');
  assert.equal(audit.control_scope, 'practice-forwarding-proxy');
});

test('upstream disconnect is unknown while actual matching request still triggers rule', async (t) => {
  const f = await fixture(t, (req) => req.socket.destroy());
  assert.equal((await request(f.port, '/ftp')).status, 502);
  const audit = rows(f.dir, 'audit.jsonl')[0];
  assert.equal(audit.action, 'unknown');
  assert.equal(audit.status, null);
  assert.equal(audit.response_bytes, undefined);
  assert.equal(audit.observed_from, 'proxy_error');
  assert.equal(audit.transport_error, 'upstream_connection_error');
  assert.equal(rows(f.dir, 'alerts.jsonl')[0].action, 'unknown');
});

test('incomplete upstream response cannot be recorded as allowed', async (t) => {
  const f = await fixture(t, (_req, res) => {
    res.writeHead(200, { 'content-length': '100' });
    res.write('short');
    setTimeout(() => res.destroy(), 10);
  });
  await assert.rejects(request(f.port, '/ftp'));
  await delay(10);
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].action, 'unknown');
  assert.equal(audit[0].status, 200);
  assert.equal(audit[0].transport_error, 'upstream_short_body');
});

test('an upstream that resets without announcing a length is a plain response error', async (t) => {
  const f = await fixture(t, (_req, res) => {
    res.writeHead(200, { 'transfer-encoding': 'chunked' });
    res.write('partial');
    setTimeout(() => res.destroy(), 10);
  });
  await assert.rejects(request(f.port, '/ftp'));
  await delay(10);
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].action, 'unknown');
  assert.equal(audit[0].transport_error, 'upstream_response_error');
  assert.equal('upstream_declared_bytes' in audit[0], false);
});

test('a short upstream body on a connection the upstream keeps open is passed on at once', async (t) => {
  let asked;
  const f = await fixture(t, (req, res) => {
    asked = req.headers.connection;
    res.writeHead(200, { 'content-length': '100' });
    res.end('short');
  });
  const started = Date.now();
  await assert.rejects(request(f.port, '/ftp'));
  assert.ok(Date.now() - started < 2000, 'the client must not wait for the upstream idle timeout');
  assert.equal(asked, 'close');
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].status, 200);
  assert.equal(audit[0].action, 'unknown');
  assert.equal(audit[0].transport_error, 'upstream_short_body');
  assert.equal(audit[0].upstream_declared_bytes, 100);
  assert.equal(audit[0].upstream_received_bytes, 5);
  assert.equal(rows(f.dir, 'alerts.jsonl').length, 1);
});

test('upstream timeout produces unknown audit and preserves real rule detection', async (t) => {
  const f = await fixture(t, () => {}, { upstreamTimeoutMs: 15 });
  assert.equal((await request(f.port, '/ftp')).status, 502);
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].action, 'unknown');
  assert.equal(audit[0].transport_error, 'upstream_timeout');
  assert.equal(rows(f.dir, 'alerts.jsonl').length, 1);
});

test('client abort records unknown once and closes the upstream request', async (t) => {
  const f = await fixture(t, (_req, res) => { res.writeHead(200); res.write('first chunk'); });
  await new Promise((accept, reject) => {
    const req = http.get({ hostname: '127.0.0.1', port: f.port, path: '/ftp' }, (res) => {
      res.on('error', () => {});
      res.once('data', () => { res.destroy(); accept(); });
    });
    req.once('error', reject);
  });
  await delay(20);
  const audit = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.length, 1);
  assert.equal(audit[0].action, 'unknown');
  assert.equal(audit[0].transport_error, 'client_aborted');
  assert.equal(rows(f.dir, 'alerts.jsonl').length, 1);
});

test('malformed path is rejected and absolute request targets cannot change the upstream', async (t) => {
  let calls = 0;
  const f = await fixture(t, (_req, res) => { calls++; res.end(); });
  assert.equal((await request(f.port, '/ftp/%ZZ')).status, 400);
  assert.equal((await request(f.port, 'http://unreachable.invalid/ftp')).status, 400);
  assert.equal(calls, 0);
  assert.equal(rows(f.dir, 'alerts.jsonl').length, 0);
  for (const row of rows(f.dir, 'audit.jsonl')) assert.equal(row.action, 'unknown');
});

test('a full log is rotated and the proxy keeps forwarding and recording', async (t) => {
  let calls = 0;
  const f = await fixture(t, (_req, res) => { calls++; res.end(); }, { maxLogBytes: 1200, heartbeatMs: 10000 });
  const ids = [];
  for (let i = 0; i < 6; i++) {
    const id = `11111111-2222-4333-8444-55555555555${i}`;
    ids.push(id);
    assert.equal((await request(f.port, `/ftp/${'a'.repeat(300)}`, { headers: { 'X-ARTEX-Verification-ID': id } })).status, 200);
  }
  assert.equal(calls, 6);
  assert.equal(f.proxy.health().healthy, true);
  assert.equal((await request(f.port, '/__artex_health')).status, 200);
  for (const name of ['audit.jsonl', 'alerts.jsonl']) {
    assert.equal(existsSync(join(f.dir, `${name}.1`)), true);
    for (const file of [name, `${name}.1`]) assert.ok(statSync(join(f.dir, file)).size <= 1200);
    // Only the two newest files are kept, and the newest records are in them, in order.
    const kept = [...rows(f.dir, `${name}.1`), ...rows(f.dir, name)].map((row) => row.artex_verification_id);
    assert.deepEqual(kept, ids.slice(-kept.length));
    assert.equal(kept.at(-1), ids.at(-1));
  }
});

test('a rotated journal starts with a continued record that names the running instance', async (t) => {
  const f = await fixture(t, undefined, { maxLogBytes: 700, heartbeatMs: 5 });
  // Wait for the second rotation, when the older file no longer begins with `started`.
  const rotatedTwice = () => existsSync(join(f.dir, 'metadata.jsonl.1')) && rows(f.dir, 'metadata.jsonl.1')[0]?.event === 'continued';
  for (let i = 0; i < 400 && !rotatedTwice(); i++) await delay(5);
  assert.equal(rotatedTwice(), true);
  await f.proxy.close();
  assert.equal(f.proxy.health().failure_code, undefined);
  const journal = rows(f.dir, 'metadata.jsonl');
  const older = rows(f.dir, 'metadata.jsonl.1');
  for (const part of [journal, older]) {
    assert.equal(part[0].event, 'continued');
    assert.equal(part[0].healthy, true);
    assert.equal(part[0].instance_id, f.proxy.health().instance_id);
    assert.equal(part[0].process_started_at, f.proxy.health().started_at);
    assert.equal(part[0].timestamp, part[1].timestamp);
  }
  const stamps = [...older, ...journal].map((row) => row.timestamp);
  assert.deepEqual(stamps, [...stamps].sort());
});

test('evidence write failure stops healthy coverage and refuses further forwarding', async (t) => {
  let calls = 0;
  // One record larger than the whole limit cannot be kept by rotating, so it is a failure.
  const f = await fixture(t, (_req, res) => { calls++; res.end(); }, { maxLogBytes: 450, heartbeatMs: 10000 });
  for (let i = 0; i < 5 && f.proxy.health().healthy; i++) await request(f.port, `/ftp/${'a'.repeat(400)}`);
  assert.equal(f.proxy.health().healthy, false);
  assert.equal(f.proxy.health().failure_code, 'LOG_SIZE_LIMIT');
  assert.equal((await request(f.port, '/__artex_health')).status, 503);
  const before = calls;
  assert.equal((await request(f.port, '/ftp')).status, 503);
  assert.equal(calls, before);
  const journal = rows(f.dir, 'metadata.jsonl');
  assert.equal(journal.at(-1).event, 'evidence_write_failed');
  assert.equal(journal.at(-1).healthy, false);
});

test('journal records continuous healthy heartbeats and graceful shutdown', async (t) => {
  const f = await fixture(t, undefined, { heartbeatMs: 10 });
  await delay(35);
  await f.proxy.close();
  const journal = rows(f.dir, 'metadata.jsonl');
  assert.equal(journal[0].event, 'started');
  assert.equal(journal.at(-1).event, 'stopped');
  assert.ok(journal.some((r) => r.event === 'heartbeat'));
  for (const row of journal) {
    assert.equal(row.instance_id, journal[0].instance_id);
    assert.equal(row.healthy, true);
    assert.equal(row.scope, 'local-practice-detector');
  }
});

test('audit and alert rows record the TCP peer, not an untrusted X-Forwarded-For, and a bounded printable User-Agent', async (t) => {
  const f = await fixture(t);
  await request(f.port, '/ftp', { headers: { 'User-Agent': 'sqlmap/1.8 (test)', 'X-Forwarded-For': '203.0.113.9' } });
  await request(f.port, '/', { headers: { 'User-Agent': `a\tb${'x'.repeat(300)}` } });
  await request(f.port, '/');
  const audit = rows(f.dir, 'audit.jsonl');
  const alerts = rows(f.dir, 'alerts.jsonl');
  assert.equal(audit[0].source_ip, '127.0.0.1');
  assert.equal(audit[0].user_agent, 'sqlmap/1.8 (test)');
  assert.equal(alerts[0].source_ip, '127.0.0.1');
  assert.equal(alerts[0].user_agent, 'sqlmap/1.8 (test)');
  assert.equal(audit[1].user_agent.length, 256);
  assert.equal(audit[1].user_agent.startsWith('a?b'), true);
  assert.equal(audit[1].user_agent_truncated, true);
  assert.equal(Object.hasOwn(audit[2], 'user_agent'), false);
  // Nobody is trusted by default: the header is only what the client claims.
  assert.equal(audit[0].forwarded_for, '203.0.113.9');
  assert.equal(alerts[0].forwarded_for, '203.0.113.9');
  assert.equal(Object.hasOwn(audit[0], 'peer_ip'), false);
  assert.equal(Object.hasOwn(audit[1], 'forwarded_for'), false);
});

test('a trusted forwarder names the client; anyone else only claims one', async (t) => {
  const seen = [];
  const f = await fixture(t, (req, res) => { seen.push(req.headers['x-forwarded-for']); res.end(); }, {
    trustedProxies: trustedProxies('127.0.0.1, 10.0.0.0/8'),
  });
  // The client wrote 203.0.113.9; the trusted hops appended 198.51.100.7 and 10.1.2.3.
  await request(f.port, '/ftp', { headers: { 'X-Forwarded-For': '203.0.113.9, 198.51.100.7, 10.1.2.3' } });
  // Malformed entries name nobody; the peer stays the source.
  await request(f.port, '/', { headers: { 'X-Forwarded-For': '198.51.100.7, not-an-ip' } });
  await request(f.port, '/', { headers: { 'X-Forwarded-For': `${'1'.repeat(300)}` } });
  const audit = rows(f.dir, 'audit.jsonl');
  const alerts = rows(f.dir, 'alerts.jsonl');
  assert.equal(audit[0].source_ip, '198.51.100.7');
  assert.equal(audit[0].peer_ip, '127.0.0.1');
  assert.equal(audit[0].forwarded_for, '203.0.113.9, 198.51.100.7, 10.1.2.3');
  assert.equal(alerts[0].source_ip, '198.51.100.7');
  assert.equal(alerts[0].peer_ip, '127.0.0.1');
  assert.equal(audit[1].source_ip, '127.0.0.1');
  assert.equal(Object.hasOwn(audit[1], 'peer_ip'), false);
  assert.equal(audit[2].source_ip, '127.0.0.1');
  assert.equal(audit[2].forwarded_for.length, 256);
  assert.equal(audit[2].forwarded_for_truncated, true);
  // The proxy passes the header on as it came: the target sees what the client sent.
  assert.deepEqual(seen, ['203.0.113.9, 198.51.100.7, 10.1.2.3', '198.51.100.7, not-an-ip', '1'.repeat(300)]);
});

test('X-Forwarded-For is read from the right, past trusted hops only', () => {
  const list = trustedProxies('10.0.0.0/8, 2001:db8::/32');
  assert.equal(forwardedClient('203.0.113.9', list), '203.0.113.9');
  assert.equal(forwardedClient('6.6.6.6, 203.0.113.9, 10.0.0.2', list), '203.0.113.9');
  assert.equal(forwardedClient('[2001:db8::5]:443, [2001:db9::1]:80', list), '2001:db9::1');
  assert.equal(forwardedClient('198.51.100.7:5123', list), '198.51.100.7');
  assert.equal(forwardedClient('::ffff:198.51.100.7', list), '198.51.100.7');
  assert.equal(forwardedClient('10.0.0.3, 10.0.0.2', list), '10.0.0.3');
  assert.equal(forwardedClient('203.0.113.9, unknown', list), null);
  assert.equal(forwardedClient('', list), null);
});

test('TRUSTED_PROXIES takes addresses, CIDR blocks and the default gateway', () => {
  assert.equal(trustedProxies(''), null);
  assert.equal(trustedProxies(undefined), null);
  assert.equal(trustedProxies(' , '), null);
  const list = trustedProxies('gateway, 192.0.2.0/24', { gateway: () => '10.210.1.1' });
  assert.equal(list.check('10.210.1.1'), true);
  assert.equal(list.check('10.210.1.2'), false);
  assert.equal(list.check('192.0.2.200'), true);
  for (const bad of ['10.0.0.0/33', 'proxy.example', '10.0.0.1/8/1', '10.0.0.0/', '::1/129', 'gateway/24']) {
    assert.throws(() => trustedProxies(bad, { gateway: () => '10.210.1.1' }), /TRUSTED_PROXIES/, bad);
  }
  assert.throws(() => trustedProxies('gateway', { gateway: () => null }), /no default gateway/);
  const routes = [
    'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT',
    'eth1\t0002D20A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0',
    'eth0\t00000000\t0101D20A\t0003\t0\t0\t0\t00000000\t0\t0\t0',
  ].join('\n');
  assert.equal(defaultGateway(routes), '10.210.1.1');
  assert.equal(defaultGateway(routes.split('\n').slice(0, 2).join('\n')), null);
});

// Approved blocks (server/practice_block.go writes the file, replacing it whole).
const later = () => new Date(Date.now() + 3_600_000).toISOString();
const earlier = () => new Date(Date.now() - 1000).toISOString();

function blocklistDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'artex-blocklist-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'blocklist.json');
  let n = 0;
  // As ARTEX does: a whole new file renamed over the old one.
  const write = (text) => {
    const next = join(dir, `next-${n++}.json`);
    writeFileSync(next, text);
    renameSync(next, file);
  };
  return { file, write, blocks: (...blocks) => write(JSON.stringify({ blocks })) };
}

async function until(check, what) {
  for (let i = 0; i < 100; i++) {
    if (await check()) return;
    await delay(20);
  }
  assert.fail(`timed out waiting for ${what}`);
}

const health = async (port) => JSON.parse((await request(port, '/__artex_health')).body);

test('a block list entry needs a positive id, one address and an end', () => {
  const blocks = parseBlocklist(JSON.stringify({ blocks: [
    { id: 1, ip: '::ffff:10.0.0.7', until: later() }, { id: 2, ip: '2001:db8::1', until: later() },
  ] }));
  assert.deepEqual([...blocks.keys()], ['10.0.0.7', '2001:db8::1']);
  assert.equal(blocks.get('10.0.0.7').id, 1);
  for (const bad of [
    'not json', '[]', '{"blocks": {}}',
    JSON.stringify({ blocks: [{ id: 0, ip: '10.0.0.7', until: later() }] }),
    JSON.stringify({ blocks: [{ id: 1.5, ip: '10.0.0.7', until: later() }] }),
    JSON.stringify({ blocks: [{ id: 1, ip: '10.0.0.0/8', until: later() }] }),
    JSON.stringify({ blocks: [{ id: 1, ip: '10.0.0.7', until: 'soon' }] }),
    JSON.stringify({ blocks: Array.from({ length: 1025 }, (_, i) => ({ id: i + 1, ip: '10.0.0.7', until: later() })) }),
  ]) {
    assert.throws(() => parseBlocklist(bad), Error, bad.slice(0, 60));
  }
});

test('an approved block is answered 403 here, recorded as blocked, and never reaches the target', async (t) => {
  const list = blocklistDir(t);
  list.blocks({ id: 7, ip: '127.0.0.1', until: later() });
  let reached = 0;
  const f = await fixture(t, (_req, res) => { reached++; res.end('origin'); },
    { blocklist: createBlocklist(list.file, { pollMs: 10 }), gateway: '172.18.0.1' });
  const res = await request(f.port, '/ftp/legal.md', { headers: { 'X-ARTEX-Verification-ID': UUID } });
  assert.equal(res.status, 403);
  assert.equal(res.body.toString(), 'Blocked by the local practice policy.\n');
  assert.equal(reached, 0);
  const [audit] = rows(f.dir, 'audit.jsonl');
  assert.equal(audit.action, 'blocked');
  assert.equal(audit.observed_from, 'proxy_block');
  assert.equal(audit.status, 403);
  assert.equal(audit.response_bytes, res.body.length);
  assert.equal(audit.block_id, 7);
  assert.equal(audit.source_ip, '127.0.0.1');
  assert.equal(audit.path, '/ftp/legal.md');
  assert.equal(audit.artex_verification_id, UUID);
  // The request is still seen by the practice rule, as one that was blocked.
  const [alert] = rows(f.dir, 'alerts.jsonl');
  assert.equal(alert.action, 'blocked');
  // Health names the blocks by id only, and the gateway.
  const status = await health(f.port);
  assert.equal(status.gateway, '172.18.0.1');
  assert.deepEqual(status.blocklist.blocks.map((b) => b.id), [7]);
  assert.match(status.blocklist.blocks[0].since, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(status.blocklist.error, undefined);
  assert.equal(JSON.stringify(status).includes('127.0.0.1'), false);

  // Lifted: the next request goes through and is recorded as allowed.
  list.blocks();
  await until(async () => (await request(f.port, '/')).status === 200, 'the block to lift');
  assert.equal(reached, 1);
  assert.equal(rows(f.dir, 'audit.jsonl').at(-1).action, 'allowed');
});

test('an ended block lets requests through; a bad file keeps the last good list and says so', async (t) => {
  const list = blocklistDir(t);
  list.blocks({ id: 1, ip: '127.0.0.1', until: earlier() });
  const f = await fixture(t, undefined, { blocklist: createBlocklist(list.file, { pollMs: 10 }) });
  assert.equal((await request(f.port, '/')).status, 200);
  assert.deepEqual((await health(f.port)).blocklist.blocks, []);

  list.blocks({ id: 2, ip: '127.0.0.1', until: later() });
  await until(async () => (await request(f.port, '/')).status === 403, 'the new block');
  const since = (await health(f.port)).blocklist.blocks[0].since;

  list.write('{"blocks": [');
  await until(async () => (await health(f.port)).blocklist.error === 'BLOCKLIST_INVALID', 'the bad file to be seen');
  assert.equal((await request(f.port, '/')).status, 403);

  // An entry kept across a rewrite keeps when it was first enforced.
  list.blocks({ id: 2, ip: '127.0.0.1', until: later() }, { id: 3, ip: '10.0.0.9', until: later() });
  await until(async () => (await health(f.port)).blocklist.blocks.length === 2, 'the rewrite');
  const status = await health(f.port);
  assert.equal(status.blocklist.error, undefined);
  assert.equal(status.blocklist.blocks.find((b) => b.id === 2).since, since);

  // No file is no block.
  rmSync(list.file);
  await until(async () => (await request(f.port, '/')).status === 200, 'the removed file');
});

test('without a block list nothing is blocked and health says nothing of one', async (t) => {
  const f = await fixture(t);
  assert.equal((await request(f.port, '/')).status, 200);
  const status = await health(f.port);
  assert.equal(status.blocklist, undefined);
  assert.equal(status.gateway, undefined);
});

test('the request target host is recorded on audit and alert, and bounded', async (t) => {
  const f = await fixture(t);
  // /ftp creates both an audit and an alert record for the same request.
  await request(f.port, '/ftp', { headers: { host: 'host.docker.internal:3000', 'X-ARTEX-Verification-ID': UUID } });
  const long = `${'a'.repeat(300)}.example:8443`;
  await request(f.port, '/', { headers: { host: long } });
  const audit = rows(f.dir, 'audit.jsonl');
  const alerts = rows(f.dir, 'alerts.jsonl');
  // The destination the client addressed is what a finding-scoped investigation filters on.
  assert.equal(audit[0].target, 'host.docker.internal:3000');
  assert.equal(alerts[0].target, 'host.docker.internal:3000');
  // Attacker-controlled, so bounded like the User-Agent.
  assert.equal(audit[1].target.length, 256);
  assert.equal(audit[1].target_truncated, true);
});
