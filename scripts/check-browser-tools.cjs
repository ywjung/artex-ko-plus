// 이미지에 든 브라우저 도구가 정말 브라우저를 띄우는지 확인한다. 이미지를 만들 때 실행된다.
//
//   docker exec -i <앱 컨테이너> /usr/local/lib/artex/as-agent node - < scripts/check-browser-tools.cjs
//
// playwright, playwright-cli, @playwright/mcp 는 저마다 정해진 Chromium 빌드 하나만 찾는다. 버전이 어긋나면
// 설치는 되고 --help 도 나오지만 브라우저는 뜨지 않으므로, 빈 페이지를 열어 본다. 밖으로는 접속하지 않는다.
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const LIMIT = 60_000;
const page = "data:text/html,<title>ready</title>";
const root = execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
const work = fs.mkdtempSync(path.join(os.tmpdir(), "browser-check-"));
process.chdir(work);

async function library() {
  const { chromium } = require(path.join(root, "playwright"));
  const browser = await chromium.launch();
  try {
    const tab = await browser.newPage();
    await tab.goto(page);
    return await tab.title();
  } finally {
    await browser.close();
  }
}

function cli() {
  const run = (...args) => execFileSync("playwright-cli", args, { encoding: "utf8", stdio: "pipe", timeout: LIMIT });
  run("open", page);
  try {
    return run("eval", "() => document.title");
  } finally {
    run("close");
  }
}

// 앱이 등록해 두는 명령(db/db.go)과 같은 인자로 띄운다.
function mcp() {
  return new Promise((resolve, reject) => {
    const child = spawn("npx", ["--no-install", "@playwright/mcp", "--headless"], { stdio: ["pipe", "pipe", "inherit"] });
    const timer = setTimeout(() => done(new Error("시간 안에 답이 없습니다")), LIMIT);
    const done = (error, text) => {
      clearTimeout(timer);
      child.stdin.end();
      child.once("close", () => (error ? reject(error) : resolve(text)));
      setTimeout(() => child.kill(), 3000).unref();
    };
    const send = (message) => child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
    let buffer = "";
    child.once("error", reject);
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      const lines = buffer.split("\n");
      buffer = lines.pop();
      for (const line of lines.filter(Boolean)) {
        const { id, result, error } = JSON.parse(line);
        if (id === 1) {
          send({ method: "notifications/initialized" });
          send({ id: 2, method: "tools/call", params: { name: "browser_navigate", arguments: { url: page } } });
        } else if (id === 2) {
          const text = (result?.content ?? []).map((part) => part.text).join("\n");
          done(error || result.isError ? new Error(error?.message ?? text) : null, text);
        }
      }
    });
    const client = { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "check", version: "1" } };
    send({ id: 1, method: "initialize", params: client });
  });
}

(async () => {
  for (const [name, check] of Object.entries({ playwright: library, "playwright-cli": cli, "@playwright/mcp": mcp })) {
    try {
      const said = await check();
      if (!said.includes("ready")) throw new Error(`페이지 제목이 보이지 않습니다: ${said}`);
      console.log(`통과  ${name}`);
    } catch (error) {
      console.error(`실패  ${name}: ${error.stderr || error.message}`);
      process.exitCode = 1;
    }
  }
  process.chdir(os.tmpdir());
  fs.rmSync(work, { recursive: true, force: true });
})();
