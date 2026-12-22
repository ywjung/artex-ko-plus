import { defineConfig, devices } from "@playwright/test";

// Browser tests of whole screens: the static export (`npm run build:static`)
// served as the Go server serves it, with each test answering /api itself
// (e2e/fake-api.ts), so no backend, database or OpenSearch is needed.
//
//   npm run build:static && npx playwright test
//
// PLAYWRIGHT_CHANNEL=chrome runs the installed Google Chrome instead of
// Playwright's own Chromium (`npx playwright install chromium`).
const port = 4319;

export default defineConfig({
  testDir: "e2e",
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    locale: "ko-KR",
    // The screens show local times: one zone keeps the expected text fixed.
    timezoneId: "Asia/Seoul",
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"], channel: process.env.PLAYWRIGHT_CHANNEL || undefined },
    },
  ],
  webServer: {
    command: "node e2e/serve.mjs",
    url: `http://127.0.0.1:${port}/`,
    env: { PORT: String(port) },
    reuseExistingServer: !process.env.CI,
  },
});
