"use client";

import * as React from "react";

// Text that does not fit ends in "…". Resting the mouse on it shows the whole, wherever it is and
// without each place having to say so. An element that has a title keeps its own.
const OURS = "data-cut-text";

function showWhole(event: MouseEvent) {
  const element = event.target;
  if (!(element instanceof HTMLElement)) return;
  if (!element.hasAttribute(OURS) && element.closest("[title]")) return;
  const cut = element.scrollWidth > element.clientWidth && getComputedStyle(element).textOverflow === "ellipsis";
  if (cut) {
    element.setAttribute(OURS, "");
    element.title = element.textContent ?? "";
  } else if (element.hasAttribute(OURS)) {
    element.removeAttribute(OURS);
    element.removeAttribute("title");
  }
}

export function CutText() {
  React.useEffect(() => {
    document.addEventListener("mouseover", showWhole);
    return () => document.removeEventListener("mouseover", showWhole);
  }, []);
  return null;
}
