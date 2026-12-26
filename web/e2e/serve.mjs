// Serves the static export (web/out, from `npm run build:static`) for the
// browser tests the way the Go server does: a path is its directory's
// index.html, and a path that is no file gets 404.html. /api is not served
// here: each test answers it itself (see fake-api.ts).
import { createHash } from "node:crypto";
import { createReadStream, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";

const root = join(import.meta.dirname, "..", "out");
const port = Number(process.env.PORT ?? 4319);
const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

function file(path) {
  try {
    const stat = statSync(path);
    if (stat.isDirectory()) return file(join(path, "index.html"));
    return stat.isFile() ? path : null;
  } catch {
    return null;
  }
}

statSync(join(root, "index.html")); // fail fast without a build

// The policy of a page, as pageCSP in server/webui_csp.go makes it.
const policy = readFileSync(join(import.meta.dirname, "..", "..", "server", "webui_csp.txt"), "utf8")
  .trim()
  .replace(/\s+/g, " ");
const policies = new Map();
function csp(path) {
  if (!policies.has(path)) {
    const inline = [...readFileSync(path, "utf8").matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
      .filter(([, attributes]) => !attributes.includes("src="))
      .map(([, , code]) => `'sha256-${createHash("sha256").update(code).digest("base64")}'`);
    policies.set(path, policy.replace("{scripts}", ["'self'", ...new Set(inline)].join(" ")));
  }
  return policies.get(path);
}

createServer((req, res) => {
  const { pathname } = new URL(req.url ?? "/", "http://127.0.0.1");
  // normalize keeps the path inside root: a leading "/.." stays at "/".
  const rel = normalize(decodeURIComponent(pathname));
  const found = file(join(root, rel)) ?? file(join(root, `${rel}.html`));
  const path = found ?? join(root, "404.html");
  res.writeHead(found ? 200 : 404, {
    "Content-Type": types[extname(path)] ?? "application/octet-stream",
    ...(path.endsWith(".html") ? { "Content-Security-Policy": csp(path) } : {}),
  });
  createReadStream(path).pipe(res);
}).listen(port, "127.0.0.1", () => console.log(`serving ${root} on http://127.0.0.1:${port}`));
