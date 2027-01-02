import type { Page } from "@playwright/test";

// Types text whose last letter the Korean input method has not finished yet, and presses
// Enter once. Chrome on a Mac sends that press twice: first for the input method (key code
// 229), which finishes the letter, and then for the page.
export async function typeThenEnter(page: Page, text: string) {
  const last = text.slice(-1);
  await page.keyboard.insertText(text.slice(0, -1));
  const browser = await page.context().newCDPSession(page);
  await browser.send("Input.imeSetComposition", { text: last, selectionStart: 1, selectionEnd: 1 });
  const key = { key: "Enter", code: "Enter" };
  await Promise.all([
    browser.send("Input.dispatchKeyEvent", { type: "rawKeyDown", windowsVirtualKeyCode: 229, ...key }),
    browser.send("Input.insertText", { text: last }),
    browser.send("Input.dispatchKeyEvent", { type: "keyUp", windowsVirtualKeyCode: 229, ...key }),
    browser.send("Input.dispatchKeyEvent", { type: "rawKeyDown", windowsVirtualKeyCode: 13, ...key }),
    browser.send("Input.dispatchKeyEvent", { type: "char", windowsVirtualKeyCode: 13, text: "\r", ...key }),
    browser.send("Input.dispatchKeyEvent", { type: "keyUp", windowsVirtualKeyCode: 13, ...key }),
  ]);
  await browser.detach();
}
