// What opens a menu, a popover or a dialog hands that to its child (`asChild`), and the child has to
// be something the keyboard can land on. A picture or a plain box that opens a menu works with the
// pointer only.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const src = join(dirname(fileURLToPath(import.meta.url)), "..");
const screens = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.isDirectory()) return screens(join(dir, entry.name));
    return entry.name.endsWith(".tsx") ? [join(dir, entry.name)] : [];
  });
// The elements that take the keyboard focus by themselves: a button, a link, and the parts built on them.
const landsOn = /^(button|a|Button|Link|SidebarMenuButton|SidebarMenuAction|InputGroupButton)$/;
// The trigger, a comment that may stand before its child, and the child: an element, or `{…}`.
const opener =
  /<((?:DropdownMenu|Popover|Dialog|AlertDialog|Sheet|Collapsible)Trigger)\b[^>]*\basChild\b[^>]*>\s*(?:\{\/\*[\s\S]*?\*\/\}\s*)*(?:<([A-Za-z][\w.]*)|\{)/g;

test("what opens a menu, a popover or a dialog is a button or a link", () => {
  const pointerOnly = [];
  let checked = 0;
  for (const file of screens(src)) {
    for (const [, trigger, child] of readFileSync(file, "utf8").matchAll(opener)) {
      // `{trigger}`: the control is passed in, and is judged where it is written.
      if (child === undefined) continue;
      checked += 1;
      if (!landsOn.test(child)) pointerOnly.push(`${relative(src, file)}: <${trigger}> wraps <${child}>`);
    }
  }
  assert.ok(checked > 0, "the screens open menus and dialogs from triggers");
  assert.deepEqual(pointerOnly, [], "the keyboard cannot land on these");
});
