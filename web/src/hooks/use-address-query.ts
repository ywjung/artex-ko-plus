import * as React from "react";

import { useSearchParams } from "next/navigation";

// useAddressQuery calls read with the query of the address when the page opens and again
// when a link or the back button changes it: Next keeps a page and its state when only
// the query differs. The function it returns lets the page itself change the query, which
// is not read back. Like useSearchParams it needs a Suspense boundary.
export function useAddressQuery(read: (query: string) => void) {
  const changed = useSearchParams();
  const known = React.useRef<string | null>(null);
  React.useEffect(() => {
    void changed;
    // The address itself, as Next may still be telling of a change before the last one.
    const query = new URLSearchParams(window.location.search).toString();
    if (query === known.current) return;
    known.current = query;
    read(query);
  }, [changed, read]);
  return React.useCallback((query: string) => {
    known.current = new URLSearchParams(query).toString();
    // null, not history.state: with its own state Next would not notice the change.
    window.history.replaceState(null, "", window.location.pathname + (known.current ? `?${known.current}` : ""));
  }, []);
}
