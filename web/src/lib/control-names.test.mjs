import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

// A field without a name is read out as "edit text" or "checkbox" and nothing more, and a voice
// command cannot address it. The browser tests see the screens they open; this sees every file.
const root = new URL("..", import.meta.url);
const FIELD =
  /<(input|select|textarea|Input|Textarea|NativeSelect|Checkbox|Switch|SelectTrigger|InputGroupInput|InputGroupTextarea|Progress|Slider|ComboboxInput|ComboboxChipsInput)(?=[\s/>])/g;

// The text of the tag that starts at `from`: up to the ">" that is in no string and no {…}.
function tagAt(text, from) {
  let depth = 0;
  let quote = "";
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote && text[i - 1] !== "\\") quote = "";
    } else if (c === '"' || c === "`" || c === "'") quote = c;
    else if (c === "{") depth++;
    else if (c === "}") depth--;
    else if (c === ">" && depth === 0) return text.slice(from, i + 1);
  }
  throw new Error(`no end of the tag at ${from}`);
}

function attribute(tag, name) {
  const found = new RegExp(`\\s${name}=(?:"([^"]*)"|\\{([^}]*(?:\\{[^}]*\\}[^}]*)*)\\})`).exec(tag);
  return found && (found[1] ?? found[2]);
}

function nameless(path) {
  // Comments may hold a quotation mark that never closes.
  const text = readFileSync(new URL(path, root), "utf8").replace(/\/\*[\s\S]*?\*\/|(?<=^|\s)\/\/ .*$/gm, (comment) =>
    comment.replace(/[^\n]/g, " "),
  );
  const labelled = [...text.matchAll(/<\w*Label\b|<label\b/g)]
    .map(({ index }) => attribute(tagAt(text, index), "htmlFor"))
    .filter(Boolean);
  return [...text.matchAll(FIELD)]
    .filter(({ index, 1: kind }) => {
      const tag = tagAt(text, index);
      if (/\s(aria-label|aria-labelledby|aria-hidden|title)[=\s/>]|\{\.\.\./.test(tag)) return false;
      if (/\stype="(hidden|file)"/.test(tag)) return false;
      // The hint in an empty field is the last thing it can go by.
      if (/input|textarea/i.test(kind) && /\splaceholder=/.test(tag)) return false;
      const id = attribute(tag, "id");
      if (id && labelled.some((label) => label === id || label.includes(`"${id}"`))) return false;
      const before = text.slice(0, index);
      const inLabel = (name) => before.lastIndexOf(`<${name}`) > before.lastIndexOf(`</${name}`);
      return !["label", "Label", "FieldLabel"].some(inLabel);
    })
    .map(({ index, 1: kind }) => `${path}:${text.slice(0, index).split("\n").length} <${kind}>`);
}

test("every field and switch has a name", () => {
  const files = readdirSync(root, { recursive: true }).filter(
    (f) => f.endsWith(".tsx") && !f.includes("components/ui/"),
  );
  assert.ok(files.length > 100);
  assert.deepEqual(files.flatMap(nameless), []);
});
