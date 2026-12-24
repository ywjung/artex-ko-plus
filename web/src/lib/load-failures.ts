// What the server could not tell the page that is open. The screens keep quiet about it in
// some hundred places and show "없음" or an empty form instead, which is not true.

const failures = new Map<string, { at: number; reason: string }>();
const listeners = new Set<() => void>();

function changed() {
  for (const listener of listeners) listener();
}

// followLoad is called as a load begins. What it returns is called as the load ends, with
// the reason if it failed. A later load of the same thing makes a failure good.
export function followLoad(path: string) {
  const resource = path.split("?")[0]; // with another filter it is still the same thing
  const page = location.pathname;
  const begun = performance.now();
  return (reason?: string) => {
    if (page !== location.pathname) return; // the page that asked is gone
    const known = failures.get(resource);
    if (reason !== undefined) failures.set(resource, { at: performance.now(), reason: known?.reason ?? reason });
    else if (known && known.at <= begun) failures.delete(resource);
    else return;
    changed();
  };
}

// loadFailure is why something on the page is missing: the reason of what failed first.
export function loadFailure(): string | undefined {
  return failures.values().next().value?.reason;
}

export function forgetLoadFailures() {
  failures.clear();
  changed();
}

export function onLoadFailure(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}
