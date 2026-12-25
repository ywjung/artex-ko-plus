// What of the browser tab a poll looks at.
type Tab = Pick<Document, "hidden" | "addEventListener" | "removeEventListener">;

// pollWhileVisible calls poll every ms milliseconds, as setInterval does, but not
// while the browser tab is hidden: nobody reads a screen in a background tab, and
// each call is a request the server answers for nothing. A tab that missed a turn
// while hidden asks once as soon as it is shown again, so what the user comes back
// to is current. Returns the function that stops it.
export function pollWhileVisible(poll: () => unknown, ms: number, tab: Tab = document): () => void {
  let missed = false;
  const timer = setInterval(() => {
    if (tab.hidden) missed = true;
    else poll();
  }, ms);
  const shown = () => {
    if (tab.hidden || !missed) return;
    missed = false;
    poll();
  };
  tab.addEventListener("visibilitychange", shown);
  return () => {
    clearInterval(timer);
    tab.removeEventListener("visibilitychange", shown);
  };
}
