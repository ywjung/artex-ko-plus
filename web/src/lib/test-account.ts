// The same rule as HidesPassword in agent/test_accounts.go, for a password not saved yet:
// a short or plain word cannot be masked in what the tools answer.
export function hidesPassword(password: string): boolean {
  return new TextEncoder().encode(password).length >= 8 && /\P{L}/u.test(password);
}
