import * as React from "react";

// Something is open over the page: a dialog, a sheet, a popover or a menu.
// What the user reads or fills in there came from the page as it is now.
const OPEN = '[role="dialog"], [role="alertdialog"], [role="menu"]';

// useAutoRefresh calls refresh once delay milliseconds have passed since the
// last load ended (loading went false); 0 turns it off. While the browser tab
// is hidden or something is open over the page it waits, and then refreshes
// within a second of the user coming back.
export function useAutoRefresh(delay: number, loading: boolean, refresh: () => void) {
  const latest = React.useRef(refresh);
  latest.current = refresh;
  React.useEffect(() => {
    if (!delay || loading) return;
    const due = Date.now() + delay;
    const timer = setInterval(() => {
      if (Date.now() >= due && !document.hidden && !document.querySelector(OPEN)) latest.current();
    }, 1000);
    return () => clearInterval(timer);
  }, [delay, loading]);
}
