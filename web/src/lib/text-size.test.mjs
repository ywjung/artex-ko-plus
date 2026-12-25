import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

// Korean letters have more strokes than Latin ones and blur together below 11 px.
test("no text is set smaller than 11 px", () => {
  const root = new URL("..", import.meta.url).pathname;
  const small = readdirSync(root, { recursive: true })
    .filter((name) => /\.(tsx?|css)$/.test(name))
    .flatMap((name) =>
      [
        ...readFileSync(join(root, name), "utf8").matchAll(
          /text-\[(\d+(?:\.\d+)?)px\]|(?:font-size|fontSize)[:=]\s*\{?(\d+(?:\.\d+)?)(?![\d.]|pt|r?em)/g,
        ),
      ]
        .filter(([, utility, declared]) => Number(utility ?? declared) < 11)
        .map(([found]) => `${name}: ${found}`),
    );
  assert.deepEqual(small, []);
});
