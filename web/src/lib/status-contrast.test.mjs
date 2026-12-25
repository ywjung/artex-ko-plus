// Status badges sit on plain cards, but also on hovered and selected rows, which
// are a shade darker (lighter in the dark theme). Their text must still reach
// WCAG AA (4.5:1) there. The colours are read from the files the app is built
// from, so a change to the tone table, the theme or the badge is checked.

import { toneClasses } from "./status.ts";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const read = (...parts) => readFileSync(join(here, ...parts), "utf8");
const palette = read("..", "..", "node_modules", "tailwindcss", "theme.css");
const globals = read("..", "app", "globals.css");
const badge = read("..", "components", "ui", "badge.tsx");

const AA = 4.5;

// --- colour maths: OKLCH → linear sRGB, alpha over a backdrop, contrast ratio ---
const oklab = ([l, c, h]) => [l, c * Math.cos((h * Math.PI) / 180), c * Math.sin((h * Math.PI) / 180)];
const linear = ([l, a, b]) => {
  const [x, y, z] = [
    l + 0.3963377774 * a + 0.2158037573 * b,
    l - 0.1055613458 * a - 0.0638541728 * b,
    l - 0.0894841775 * a - 1.291485548 * b,
  ].map((v) => v ** 3);
  return [
    4.0767416621 * x - 3.3077115913 * y + 0.2309699292 * z,
    -1.2684380046 * x + 2.6097574011 * y - 0.3413193965 * z,
    -0.0041960863 * x - 0.7034186147 * y + 1.707614701 * z,
  ].map((v) => Math.min(1, Math.max(0, v)));
};
const encode = (v) => (v <= 0.0031308 ? 12.92 * v : 1.055 * v ** (1 / 2.4) - 0.055);
const decode = (v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
// Browsers blend a translucent fill with what is behind it in gamma-encoded sRGB.
const over = (top, alpha, backdrop) => top.map((v, i) => decode(encode(v) * alpha + encode(backdrop[i]) * (1 - alpha)));
const luminance = ([r, g, b]) => 0.2126 * r + 0.7152 * g + 0.0722 * b;
const contrast = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

// --- reading colours from the source files ---
const parseOklch = (text, where) => {
  // A grey has no hue: the palette writes `none` for it.
  const m = /oklch\(\s*([\d.]+)(%?)\s+([\d.]+)\s+([\d.]+|none)/.exec(text);
  assert.ok(m, `${where} is not an oklch colour: ${text}`);
  return [Number(m[1]) / (m[2] ? 100 : 1), Number(m[3]), m[4] === "none" ? 0 : Number(m[4])];
};
const declared = (css, name, where) => {
  const m = new RegExp(`--${name}:\\s*([^;]+);`).exec(css);
  assert.ok(m, `--${name} is missing from ${where}`);
  return m[1];
};
const darkAt = globals.indexOf("\n.dark {");
assert.ok(darkAt > 0, "globals.css has a .dark block");
const themes = { light: globals.slice(0, darkAt), dark: globals.slice(darkAt) };
const token = (theme, name) => oklab(parseOklch(declared(themes[theme], name, `the ${theme} theme`), `--${name}`));
const named = (theme, name) => {
  if (name === "white") return oklab([1, 0, 0]);
  if (/^[a-z]+-\d+$/.test(name)) return oklab(parseOklch(declared(palette, `color-${name}`, "the palette"), name));
  return token(theme, name);
};

// The rows a badge is drawn on: a card, a hovered or chosen row (muted, which
// secondary and accent equal), and a chosen row marked with 5% of the primary.
const backdrops = (theme) => {
  const card = linear(token(theme, "card"));
  return {
    card,
    "a muted row": linear(token(theme, "muted")),
    "a selected row": over(linear(token(theme, "primary")), 0.05, card),
  };
};

// `text-amber-700 dark:text-amber-400` → the class for one theme, dark falling back to light.
const classFor = (classes, prefix, theme) => {
  const list = classes.split(/\s+/);
  const pick = (lead) => list.find((c) => c.startsWith(`${lead}${prefix}-`))?.slice(lead.length + prefix.length + 1);
  return (theme === "dark" && pick("dark:")) || pick("");
};
const fill = (theme, value) => {
  const [name, alpha] = value.split("/");
  return { colour: linear(named(theme, name)), alpha: alpha ? Number(alpha) / 100 : 1 };
};
const checkBadge = (label, theme, text, background) => {
  for (const [where, backdrop] of Object.entries(backdrops(theme))) {
    const ratio = contrast(text, over(background.colour, background.alpha, backdrop));
    assert.ok(ratio >= AA, `${label}, ${theme} theme, on ${where}: ${ratio.toFixed(2)}:1 is below ${AA}:1`);
  }
};

test("every status tone is readable on a card and on a hovered or selected row", () => {
  for (const [tone, classes] of Object.entries(toneClasses)) {
    for (const theme of ["light", "dark"]) {
      const text = linear(named(theme, classFor(classes, "text", theme)));
      checkBadge(`the ${tone} tone`, theme, text, fill(theme, classFor(classes, "bg", theme)));
    }
  }
});

test("the red badge is readable on a card and on a hovered or selected row", () => {
  const classes = /destructive:\s*"([^"]+)"/.exec(badge)?.[1];
  assert.ok(classes, "badge.tsx has a destructive variant");
  // Its text is the theme's red pulled toward the main text colour, so it follows a colour preset.
  assert.equal(classFor(classes, "text", "light"), "destructive-strong");
  const mix = /color-mix\(in oklab, var\(--destructive\) (\d+)%, var\(--foreground\)\)/.exec(
    declared(globals, "color-destructive-strong", "globals.css"),
  );
  assert.ok(mix, "--color-destructive-strong mixes the red with the main text colour");
  const share = Number(mix[1]) / 100;
  for (const theme of ["light", "dark"]) {
    const red = token(theme, "destructive");
    const text = linear(red.map((v, i) => v * share + token(theme, "foreground")[i] * (1 - share)));
    checkBadge("the red badge", theme, text, fill(theme, classFor(classes, "bg", theme)));
  }
});

// The screens' own source files.
const screens = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return screens(path);
    return /\.tsx?$/.test(entry.name) ? [path] : [];
  });
// Class names as they are written together in one class string: `text-xs text-amber-700 dark:text-amber-500`.
const classStrings = (source) => source.match(/[\w!./:[\]#%-]+(?: [\w!./:[\]#%-]+)*/g) ?? [];
const inPalette = (name) => palette.includes(`--color-${name}:`);
const sized = (names, lead) => names.some((name) => new RegExp(`^${lead}-[\\d.]+$`).test(name));
// WCAG asks 3:1 of an icon and of large text (24px and up), 4.5:1 of other text.
const AA_LARGE = 3;

// How to mend a colour that is too dim in a theme.
const mend = {
  light: "write a darker `text-…`, and keep the dark theme's colour with a `dark:text-…` beside it",
  dark: "write a lighter `dark:text-…` in the same class string",
};

for (const theme of ["light", "dark"]) {
  test(`every text colour the screens write is readable in the ${theme} theme, on a card and on a hovered or selected row`, () => {
    const src = join(here, "..");
    const rows = Object.values(backdrops(theme));
    const dim = new Set();
    let checked = 0;
    for (const file of screens(src)) {
      for (const classes of classStrings(readFileSync(file, "utf8"))) {
        const names = classes.split(" ");
        // The dark theme shows what is written for it (`dark:…`) where there is such a name,
        // and otherwise, like the light theme, the name written for both.
        const written = (lead) => {
          const after = (prefix) =>
            names
              .filter((name) => name.startsWith(prefix + lead))
              .map((name) => name.slice(prefix.length + lead.length));
          return { own: theme === "dark" ? after("dark:") : [], both: after("") };
        };
        // A colour with an opacity (`…/60`) is faint on purpose: the dots of a canvas, not text.
        const colour = (name) => /^[a-z]+-\d+$/.test(name) && inPalette(name);
        const text = written("text-");
        const shown = text.own.some(colour) ? text.own.filter(colour) : text.both.filter(colour);
        if (shown.length === 0) continue;

        // A fill written in the same string lies between the text and the row. One this test
        // cannot work out (a gradient, a colour of its own) leaves the string unjudged.
        const fills = written("bg-");
        const value = [...fills.own, ...fills.both].find((name) => name !== "transparent");
        const base = value?.split("/")[0];
        if (base && !(base === "white" || inPalette(base) || themes[theme].includes(`--${base}:`))) continue;
        const paint = value ? fill(theme, value) : undefined;

        const graphic = sized(names, "size") || (sized(names, "h") && sized(names, "w"));
        const need = graphic || names.some((name) => /^text-[2-9]xl$/.test(name)) ? AA_LARGE : AA;
        checked += 1;
        for (const name of shown) {
          const ink = linear(named(theme, name));
          const ratios = rows.map((row) => contrast(ink, paint ? over(paint.colour, paint.alpha, row) : row));
          const worst = Math.min(...ratios);
          if (worst < need) {
            dim.add(`${relative(src, file)}: "${classes}" shows ${name} at ${worst.toFixed(2)}:1, below ${need}:1`);
          }
        }
      }
    }
    assert.ok(checked > 0, "the screens write text colours");
    assert.deepEqual([...dim], [], `too dim in the ${theme} theme: ${mend[theme]}`);
  });
}
