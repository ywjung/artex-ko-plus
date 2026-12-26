// The login itself is in a cookie that no script can read (server/session_cookie.go), so
// text that slips a script into a page cannot take it. What the app keeps is only that this
// browser signed in, and as whom, to choose between the login page and the screens. The
// server decides on every call: a 401 leads back to the login page (lib/api.ts).
const SIGNED_IN = "artex_signed_in";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

// Earlier versions kept the token itself where scripts could read it.
function dropOldToken() {
  localStorage.removeItem("artex_token");
  // biome-ignore lint/suspicious/noDocumentCookie: the earlier version set it this way
  document.cookie = "artex_token=; path=/; max-age=0";
}

export const auth = {
  signedIn(): boolean {
    if (typeof window === "undefined") return false;
    // The demo has no login: open the screens at once.
    return process.env.NEXT_PUBLIC_MOCK === "1" || localStorage.getItem(SIGNED_IN) !== null;
  },

  remember(name: string): void {
    dropOldToken();
    localStorage.setItem(SIGNED_IN, name);
  },

  forget(): void {
    dropOldToken();
    localStorage.removeItem(SIGNED_IN);
  },

  getCurrentUser(): CurrentUser | null {
    const name = typeof window === "undefined" ? null : localStorage.getItem(SIGNED_IN);
    return name ? { id: "1", name, username: name, email: "", avatar: "", role: "operator" } : null;
  },
};
