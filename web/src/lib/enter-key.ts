import type * as React from "react";

// While a letter is being composed (Korean, Chinese, Japanese) Enter finishes that letter.
// Chrome on a Mac then sends the same press once more as a plain Enter: to act on both
// would add or save the same thing twice.
export function isEnter(e: React.KeyboardEvent): boolean {
  return e.key === "Enter" && !e.nativeEvent.isComposing && e.nativeEvent.keyCode !== 229;
}
