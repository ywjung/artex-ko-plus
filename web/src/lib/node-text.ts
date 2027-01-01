// What a node of a task's record says: the first of fields that its JSON payload fills in, or
// the payload as it is when it has none of them or, as in older records, is plain text.
export function nodeText(payload: string | undefined, fields: readonly string[]): string {
  const raw = payload ?? "";
  try {
    const saved = Object(JSON.parse(raw)) as Record<string, unknown>;
    for (const field of fields) {
      const text = saved[field];
      if (typeof text === "string" && text.trim()) return text;
    }
  } catch {
    // plain text
  }
  return raw.trim() ? raw : "";
}
