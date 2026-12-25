import { pollWhileVisible } from "./poll.ts";
import assert from "node:assert/strict";
import test, { mock } from "node:test";

// A browser tab as the page sees it: shown or hidden, and telling when that changes.
function tab() {
  const listeners = new Set();
  return {
    hidden: false,
    addEventListener: (_name, fn) => listeners.add(fn),
    removeEventListener: (_name, fn) => listeners.delete(fn),
    show(shown) {
      this.hidden = !shown;
      for (const fn of listeners) fn();
    },
    listeners,
  };
}

test("a hidden tab asks nothing, and catches up once when it is shown again", () => {
  mock.timers.enable({ apis: ["setInterval"] });
  try {
    const doc = tab();
    let calls = 0;
    const stop = pollWhileVisible(() => calls++, 5000, doc);
    mock.timers.tick(10_000);
    assert.equal(calls, 2);

    doc.show(false);
    mock.timers.tick(60_000);
    assert.equal(calls, 2); // nothing while nobody looks

    doc.show(true);
    assert.equal(calls, 3); // what was missed, at once
    mock.timers.tick(5000);
    assert.equal(calls, 4);

    stop();
    mock.timers.tick(20_000);
    doc.show(false);
    doc.show(true);
    assert.equal(calls, 4);
    assert.equal(doc.listeners.size, 0);
  } finally {
    mock.timers.reset();
  }
});

test("a tab shown again before a turn was missed does not ask twice", () => {
  mock.timers.enable({ apis: ["setInterval"] });
  try {
    const doc = tab();
    let calls = 0;
    const stop = pollWhileVisible(() => calls++, 5000, doc);
    doc.show(false);
    mock.timers.tick(1000);
    doc.show(true);
    assert.equal(calls, 0);
    mock.timers.tick(4000);
    assert.equal(calls, 1);
    stop();
  } finally {
    mock.timers.reset();
  }
});
