import { test as base, expect, type Page } from "@playwright/test";

// A fake ARTEX API for browser tests: the test answers the calls its screen
// makes, the app shell's own polling is answered here, and any other call is
// recorded as unexpected (and refused) so a test notices a new dependency.

export interface ApiCall {
  method: string;
  path: string; // without /api
  query: URLSearchParams;
  body: unknown;
  authorization?: string; // the screens send none: the login is in a cookie no script can read
}

export interface ApiReply {
  status?: number;
  json?: unknown;
  body?: string; // sent as is, with contentType
  contentType?: string;
  headers?: Record<string, string>;
}

export type ApiHandler = (call: ApiCall) => ApiReply | undefined;

// What keeps a screen from being used by someone who does not see it: a control without a name
// is read out as just "button", and the main area and the first heading are where they start.
const NAMELESS =
  /^\s*- (button|link|textbox|searchbox|combobox|checkbox|switch|radio|spinbutton|slider|tab|dialog|alertdialog|menuitem|option|progressbar)(?: \[[^\]]*\])*(?::.*)?$/;

async function unusable(page: Page): Promise<string[]> {
  const controls = (await page.locator("body").ariaSnapshot()).split("\n");
  const found = controls.flatMap((line) => NAMELESS.exec(line)?.[1] ?? []).map((role) => `${role} without a name`);
  const areas = await page.locator("main, [role=main]").count();
  if (areas !== 1) found.push(`${areas} main areas`);
  const titles = await page.locator("h1").count();
  if (titles !== 1) found.push(`${titles} first headings`);
  return found;
}

// The tests' own `test`: one in which a screen asks for a label that is in no message
// file fails. The app only logs that, and shows the label's key. So does one that ends on a
// screen that cannot be used without seeing it, and one whose screen loads or runs something
// the content security policy refuses (server/webui_csp.txt, sent by serve.mjs too).
export const test = base.extend<{ labels: undefined; policy: undefined; usable: undefined }>({
  policy: [
    async ({ page }, use) => {
      const refused: string[] = [];
      page.on("console", (message) => {
        if (message.text().includes("Content Security Policy")) refused.push(message.text());
      });
      await use(undefined);
      expect(refused).toEqual([]);
    },
    { auto: true },
  ],
  labels: [
    async ({ page }, use) => {
      const missing: string[] = [];
      page.on("console", (message) => {
        if (message.type() === "error" && message.text().includes("MISSING_MESSAGE")) missing.push(message.text());
      });
      await use(undefined);
      expect(missing).toEqual([]);
    },
    { auto: true },
  ],
  usable: [
    async ({ page }, use, testInfo) => {
      await use(undefined);
      if (testInfo.status !== testInfo.expectedStatus || page.isClosed() || !page.url().startsWith("http")) return;
      await expect.poll(() => unusable(page), { timeout: 3000 }).toEqual([]);
    },
    { auto: true },
  ],
});

// What the app itself remembers of a login: whose it is.
export const SIGNED_IN = { key: "artex_signed_in", name: "e2e" };

function shell(call: ApiCall): ApiReply | undefined {
  if (call.method !== "GET") return undefined;
  switch (call.path) {
    case "/health":
      return { json: { ok: true, db: "ok", service: "artex", version: "e2e" } };
    case "/intercept/pending":
      return { json: { pending: [] } };
    case "/update/check":
      return { json: {} };
  }
  return undefined;
}

// signedIn: false leaves the browser without a login, for the sign-in tests.
export async function fakeApi(page: Page, handle: ApiHandler, { signedIn = true } = {}) {
  const calls: ApiCall[] = [];
  const unexpected: string[] = [];
  if (signedIn) await page.addInitScript(({ key, name }) => window.localStorage.setItem(key, name), SIGNED_IN);
  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const raw = request.postData();
    let body: unknown = raw;
    try {
      body = raw ? JSON.parse(raw) : undefined;
    } catch {
      // keep the text
    }
    const call: ApiCall = {
      method: request.method(),
      path: url.pathname.replace(/^\/api/, ""),
      query: url.searchParams,
      body,
      authorization: request.headers().authorization,
    };
    calls.push(call);
    const reply = handle(call) ?? shell(call);
    if (!reply) {
      unexpected.push(`${call.method} ${call.path}`);
      await route.fulfill({ status: 404, json: { error: "not faked" } });
      return;
    }
    if (reply.body !== undefined || reply.status === 204) {
      await route.fulfill({
        status: reply.status ?? 200,
        body: reply.body ?? "",
        contentType: reply.contentType,
        headers: reply.headers,
      });
      return;
    }
    await route.fulfill({ status: reply.status ?? 200, json: reply.json ?? {}, headers: reply.headers });
  });
  return { calls, unexpected };
}
