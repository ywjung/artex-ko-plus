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
// A colour preset overrides the theme's tokens: "soft-pop light", "soft-pop dark" and so on. The
// first declaration found is the one that counts, so what overrides stands before what it overrides.
const presetDir = join(here, "..", "styles", "presets");
for (const file of readdirSync(presetDir).filter((name) => name.endsWith(".css"))) {
  const css = readFileSync(join(presetDir, file), "utf8");
  const preset = file.replace(/\.css$/, "");
  const presetDarkAt = css.indexOf("\n.dark:root[");
  assert.ok(presetDarkAt > 0, `${file} has a dark block`);
  themes[`${preset} light`] = css.slice(0, presetDarkAt) + themes.light;
  themes[`${preset} dark`] = css.slice(presetDarkAt) + css.slice(0, presetDarkAt) + themes.dark;
}
const looks = Object.keys(themes);
const isDark = (theme) => theme.endsWith("dark");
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
    "the page": linear(token(theme, "background")),
  };
};

// `text-amber-700 dark:text-amber-400` → the class for one theme, dark falling back to light.
const classFor = (classes, prefix, theme) => {
  const list = classes.split(/\s+/);
  const pick = (lead) => list.find((c) => c.startsWith(`${lead}${prefix}-`))?.slice(lead.length + prefix.length + 1);
  return (isDark(theme) && pick("dark:")) || pick("");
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
    for (const theme of looks) {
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
  for (const theme of looks) {
    const red = token(theme, "destructive");
    const text = linear(red.map((v, i) => v * share + token(theme, "foreground")[i] * (1 - share)));
    checkBadge("the red badge", theme, text, fill(theme, classFor(classes, "bg", theme)));
  }
});

// The theme's own colours that the screens write as text on a card, a row or the page.
const textTokens = ["primary", "destructive", "destructive-strong", "muted-foreground"];
// Colours made for the bars and lines of a chart: a preset picks them to be told apart, not to be read.
const chartTokens = ["chart-1", "chart-2", "chart-3", "chart-4", "chart-5"];

// The screens' own source files.
const screens = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return screens(path);
    return /\.tsx?$/.test(entry.name) ? [path] : [];
  });
// Class names as they are written together in one class string: `text-xs text-amber-700 dark:text-amber-500`.
// A name may carry a condition written with other signs: `data-[state=open]:…`, `[&>svg]:…`.
const classStrings = (source) => source.match(/[\w!./:[\]#%=*&>()~+,'@^|-]+(?: [\w!./:[\]#%=*&>()~+,'@^|-]+)*/g) ?? [];
// The names of a class string, and those of the texts it draws itself: the number before a line of code
// (`before:content-[…]`), the number of a list item (`marker:…`).
const withDrawnTexts = (classes) => {
  // `text-amber-950!` is the same colour, said with more weight.
  const names = classes.split(" ").map((name) => name.replace(/!$/, ""));
  const drawn = ["before:", "after:", "marker:"].map((lead) =>
    names.filter((name) => name.startsWith(lead)).map((name) => name.slice(lead.length)),
  );
  return [names, ...drawn].filter((some) => some.length > 0).map((some) => [classes, some]);
};
const inPalette = (name) => palette.includes(`--color-${name}:`);
const sized = (names, lead) => names.some((name) => new RegExp(`^${lead}-[\\d.]+$`).test(name));
// WCAG asks 3:1 of an icon and of large text (24px and up), 4.5:1 of other text.
const AA_LARGE = 3;

const needOf = (names) => {
  const graphic = sized(names, "size") || (sized(names, "h") && sized(names, "w"));
  return graphic || names.some((name) => /^text-[2-9]xl$/.test(name)) ? AA_LARGE : AA;
};

// How to mend a colour that is too dim in a theme.
const mend = {
  light: "write a darker `text-…`, and keep the dark theme's colour with a `dark:text-…` beside it",
  dark: "write a lighter `dark:text-…` in the same class string",
};

for (const theme of looks) {
  test(`every text colour the screens write is readable in the ${theme} theme, on a card and on a hovered or selected row`, () => {
    const src = join(here, "..");
    const rows = Object.values(backdrops(theme));
    const dim = new Set();
    let checked = 0;
    for (const file of screens(src)) {
      for (const [classes, names] of classStrings(readFileSync(file, "utf8")).flatMap(withDrawnTexts)) {
        // The dark theme shows what is written for it (`dark:…`) where there is such a name,
        // and otherwise, like the light theme, the name written for both.
        const written = (lead) => {
          const after = (prefix) =>
            names
              .filter((name) => name.startsWith(prefix + lead))
              .map((name) => name.slice(prefix.length + lead.length));
          return { own: isDark(theme) ? after("dark:") : [], both: after("") };
        };
        // A palette colour with an opacity (`…/60`) is faint on purpose: the dots of a canvas, not text.
        // So is a grey icon beside a text; a text in a fainter grey is still to be read.
        const token = (name) =>
          [...textTokens, ...chartTokens].includes(
            sized(names, "size") || sized(names, "h") ? name : name.split("/")[0],
          );
        const fills = written("bg-");
        // White or black is only ever written over a fill, and is judged where the fill stands beside it.
        const plain = (name) => /^(white|black)$/.test(name) && [...fills.own, ...fills.both].length > 0;
        const colour = (name) => (/^[a-z]+-\d+$/.test(name) && inPalette(name)) || token(name) || plain(name);
        const text = written("text-");
        const shown = text.own.some(colour) ? text.own.filter(colour) : text.both.filter(colour);
        if (shown.length === 0) continue;

        // A fill written in the same string lies between the text and the row. One this test
        // cannot work out (a gradient, a colour of its own) leaves the string unjudged.
        const value = [...fills.own, ...fills.both].find((name) => name !== "transparent");
        const base = value?.split("/")[0];
        if (base && !(base === "white" || inPalette(base) || themes[theme].includes(`--${base}:`))) continue;
        const paint = value ? fill(theme, value) : undefined;

        const need = needOf(names);
        checked += 1;
        for (const name of shown) {
          const [inkName, share] = name.split("/");
          const ink = colourOf(theme, inkName, "text").colour;
          const ratios = rows.map((row) => {
            const under = paint ? over(paint.colour, paint.alpha, row) : row;
            return contrast(share ? over(ink, Number(share) / 100, under) : ink, under);
          });
          const worst = Math.min(...ratios);
          if (worst < need) {
            dim.add(`${relative(src, file)}: "${classes}" shows ${name} at ${worst.toFixed(2)}:1, below ${need}:1`);
          }
        }
      }
    }
    assert.ok(checked > 0, "the screens write text colours");
    assert.deepEqual([...dim], [], `too dim in the ${theme} theme: ${mend[isDark(theme) ? "dark" : "light"]}`);
  });
}

// --- in another state: under the pointer, under keyboard focus, pressed, chosen ---
// The names of a class string. One written in single quotes keeps a quote on its first and last name.
const namesOf = (classes) =>
  classes
    .split(" ")
    .map((name) => name.replace(/^'+|[',]+$/g, ""))
    .filter(Boolean);
// A class name's conditions and what it sets: `dark:hover:bg-muted/50` is ["dark", "hover"] and `bg-muted/50`.
const parts = (name) => {
  const when = [];
  let depth = 0;
  let from = 0;
  for (let at = 0; at < name.length; at += 1) {
    if ("[(".includes(name[at])) depth += 1;
    else if ("])".includes(name[at])) depth -= 1;
    else if (name[at] === ":" && depth === 0) {
      when.push(name.slice(from, at));
      from = at + 1;
    }
  }
  return { when, sets: name.slice(from) };
};
// What a condition tells about the element.
const chosen =
  /^(aria-(selected|expanded|checked|pressed|current)|data-(active|open|selected|highlighted|checked|pressed|popup-open|on)|data-\[(state=(active|open|on|checked|selected)|selected(-single)?=true|range-(start|middle|end)=true|active=true)\])$/;
const stateOf = (condition) => {
  if (condition === "dark") return "dark";
  // Written for another element (a child, a part such as the placeholder), or for one that cannot be used.
  if (/^(\*\*?|\[.*|placeholder|file|selection|marker|before|after|backdrop)$/.test(condition)) return "elsewhere";
  const bare = condition.replace(/^(group|peer)-/, "").replace(/\/[\w-]+$/, "");
  if (/^(disabled|data-disabled|data-\[disabled.*|aria-disabled)$/.test(bare)) return "elsewhere";
  if (bare === "hover") return "pointer";
  if (/^focus(-visible|-within)?$/.test(bare)) return "focus";
  if (bare === "active") return "pressed";
  return chosen.test(bare) ? "chosen" : "other";
};
// Where two rules apply, the one with more conditions outweighs the other, and of two with as many
// the one later in the built stylesheet wins. The stylesheet orders rules by their conditions, like this:
const stylesheetOrder = [
  /^not-/,
  /^group-/,
  /^peer-/,
  /^focus-within$/,
  /^hover$/,
  /^focus$/,
  /^focus-visible$/,
  /^active$/,
  /^in-/,
  /^has-/,
  /^aria-/,
  /^data-/,
  /^(sm|md|lg|xl|2xl|max-|min-|@)/,
  /^dark$/,
];
const place = (condition) => stylesheetOrder.findIndex((one) => one.test(condition));
// A screen width and `in-…` add nothing to a rule's weight.
const weight = (rule) => rule.when.filter((condition) => !/^(sm|md|lg|xl|2xl|max-|min-|@|in-)/.test(condition)).length;
const outweighs = (a, b) => {
  if (weight(a) !== weight(b)) return weight(a) > weight(b);
  const [mine, theirs] = [a, b].map((rule) => rule.when.map(place).sort((x, y) => y - x));
  const at = mine.findIndex((value, index) => value !== theirs[index]);
  return at < 0 ? a.at > b.at : mine[at] > (theirs[at] ?? -1);
};
// `text-…` and `bg-…` names that set something other than a colour.
const notColour = {
  text: /^(xs|sm|base|lg|xl|[2-9]xl|left|center|right|justify|start|end|wrap|nowrap|balance|pretty|ellipsis|clip|current|inherit|shadow.*)$/,
  bg: /^(clip-.*|gradient-.*|linear-.*|radial.*|conic.*|none|cover|contain|center|no-repeat|repeat.*|fixed|local|scroll|origin-.*|blend-.*|size-.*|position-.*|auto|top|bottom|left|right|current|inherit)$/,
};
// The text colour and the fill a class string shows in each state it writes a colour for. A state is
// taken on its own: the conditions of one rule, with every rule that asks no more than those.
const inState = (names, theme, wanted) => {
  const rules = [];
  names.forEach((name, at) => {
    const { when, sets } = parts(name);
    const kind = ["text", "bg"].find((lead) => sets.startsWith(`${lead}-`));
    if (!kind) return;
    const value = sets.slice(kind.length + 1);
    const states = when.map(stateOf);
    if (notColour[kind].test(value) || states.includes("elsewhere")) return;
    rules.push({ kind, value, when, states, at });
  });
  const moments = new Map();
  for (const rule of rules) {
    if (!rule.states.some((state) => wanted.includes(state))) continue;
    const held = rule.when.filter((condition) => condition !== "dark");
    moments.set([...held].sort().join(" "), held);
  }
  const moved = (rule) => rule.states.some((state) => state !== "dark" && state !== "other");
  return [...moments.values()].flatMap((held) => {
    const shown = (kind) =>
      rules
        .filter((rule) => rule.kind === kind)
        .filter((rule) => rule.when.every((one) => (one === "dark" ? isDark(theme) : held.includes(one))))
        .reduce((best, rule) => (!best || outweighs(rule, best) ? rule : best), undefined);
    const text = shown("text");
    const bg = shown("bg");
    // A string that leaves the text colour to its surroundings cannot be judged alone.
    if (!text || !(moved(text) || (bg && moved(bg)))) return [];
    return [{ held, text: text.value, bg: bg?.value }];
  });
};
// A colour that globals.css mixes from two of the theme's: `color-mix(in oklab, var(--primary) 80%, var(--foreground))`.
const mixed = (theme, name) => {
  const mix = /color-mix\(in oklab, var\(--([\w-]+)\) (\d+)%, var\(--([\w-]+)\)\)/.exec(
    declared(globals, name, "globals.css"),
  );
  assert.ok(mix, `--${name} mixes two colours of the theme`);
  const share = Number(mix[2]) / 100;
  return token(theme, mix[1]).map((v, i) => v * share + token(theme, mix[3])[i] * (1 - share));
};
// A colour by the name a class gives it, with how much of it the theme declares
// (`oklch(1 0 0 / 15%)`), or nothing when the theme has no colour of that name.
const colourOf = (theme, name, as) => {
  // `text-…` looks for a text colour of that name first.
  if (as === "text" && globals.includes(`--text-color-${name}:`)) {
    return { colour: linear(mixed(theme, `text-color-${name}`)), alpha: 1 };
  }
  // `bg-input` looks for a fill of that name first, and a preset may name one.
  if (as === "fill" && globals.includes(`--background-color-${name}:`) && themes[theme].includes(`--${name}-fill:`)) {
    return colourOf(theme, `${name}-fill`);
  }
  if (name === "destructive-strong") return { colour: linear(mixed(theme, "color-destructive-strong")), alpha: 1 };
  if (name === "black") return { colour: [0, 0, 0], alpha: 1 };
  if (name === "white" || inPalette(name)) return { colour: linear(named(theme, name)), alpha: 1 };
  if (!themes[theme].includes(`--${name}:`)) return undefined;
  const share = /\/\s*([\d.]+)(%?)\s*\)/.exec(declared(themes[theme], name, `the ${theme} theme`));
  return { colour: linear(token(theme, name)), alpha: share ? Number(share[1]) / (share[2] ? 100 : 1) : 1 };
};
// The class strings whose text is too dim in one of the states asked for, and how many were judged.
const dimInState = (theme, wanted) => {
  const src = join(here, "..");
  const rows = Object.values(backdrops(theme));
  const wrong = new Set();
  let checked = 0;
  for (const file of screens(src)) {
    for (const classes of classStrings(readFileSync(file, "utf8"))) {
      const names = namesOf(classes);
      for (const { held, text, bg } of inState(names, theme, wanted)) {
        // A value in brackets is a colour of its own, and a text colour with an opacity is faint on purpose.
        const worked = (value) => /^[a-z][a-z0-9-]*(\/\d+)?$/.test(value);
        if (!worked(text) || text.includes("/") || (bg && !worked(bg))) continue;
        const ink = colourOf(theme, text, "text");
        // `peer-hover/button:text-accent-foreground`: the neighbour draws the fill this colour is made for.
        const beside = held.some((state) => /^(group|peer)-/.test(state)) && /^(.+)-foreground$/.exec(text)?.[1];
        const [fillName, share] = (bg ?? (beside || undefined))?.split("/") ?? [];
        const paint = fillName && fillName !== "transparent" ? colourOf(theme, fillName, "fill") : undefined;
        const missing = [
          ...(ink ? [] : [`text-${text}`]),
          ...(fillName && fillName !== "transparent" && !paint ? [`bg-${fillName}`] : []),
        ];
        for (const name of missing) {
          wrong.add(`${relative(src, file)}: "${classes}" writes ${name}, a colour the theme does not have`);
        }
        if (missing.length > 0) continue;

        const need = needOf(names);
        const alpha = paint ? paint.alpha * (share ? Number(share) / 100 : 1) : 0;
        checked += 1;
        const worst = Math.min(
          ...rows.map((row) => contrast(ink.colour, paint ? over(paint.colour, alpha, row) : row)),
        );
        if (worst < need) {
          const on = bg ? `bg-${bg}` : "the row";
          wrong.add(
            `${relative(src, file)}: "${classes}" shows ${text} on ${on} at ${worst.toFixed(2)}:1, below ${need}:1 (${held.join(" and ")})`,
          );
        }
      }
    }
  }
  return { checked, wrong: [...wrong] };
};

for (const theme of looks) {
  test(`every text colour the screens write stays readable in the ${theme} theme while the pointer is on it`, () => {
    const { checked, wrong } = dimInState(theme, ["pointer"]);
    assert.ok(checked > 0, "the screens write colours for the pointer");
    assert.deepEqual(wrong, [], `in the ${theme} theme while the pointer is on it`);
  });

  test(`every text colour the screens write stays readable in the ${theme} theme under keyboard focus, while pressed and when chosen`, () => {
    const { checked, wrong } = dimInState(theme, ["focus", "pressed", "chosen"]);
    assert.ok(checked > 0, "the screens write colours for those states");
    assert.deepEqual(wrong, [], `in the ${theme} theme under keyboard focus, while pressed or when chosen`);
  });
}

// --- where the keyboard is ---
// WCAG asks 3:1 of the mark that shows which control the keyboard is on.
const AA_MARK = 3;
const focusOn = (condition) =>
  /^(group-|peer-)?focus(-visible|-within)?(\/[\w-]+)?$/.test(condition) ||
  /^has-\[.*:focus(-visible|-within)?\]$/.test(condition) ||
  // The date grid marks the day the keyboard is on through its cell.
  /^group-data-\[focused=true\](\/[\w-]+)?$/.test(condition);
// Every outline starts from the colour globals.css gives all elements.
const outlineOfAll = /@apply[^;]*\boutline-([a-z][\w-]*(?:\/\d+)?)/.exec(globals)?.[1];
// What a name does to the things a focus mark is made of: a ring, an outline, a border.
const markPart = (sets) => {
  if (/^outline-(none|hidden)$/.test(sets)) return ["no outline", true];
  if (/^border-(none|0)$/.test(sets)) return ["border", false];
  const width = /^(ring|outline)(?:-(\d+|\[\d+px\]))?$/.exec(sets);
  if (width) return [width[1], !/^(0|\[0px\])$/.test(width[2] ?? "1")];
  const colour = /^(ring|outline|border)-([a-z][a-z0-9-]*(?:\/\d+)?)$/.exec(sets);
  const notAColour =
    /^(inset|offset-.*|solid|dashed|dotted|double|none|hidden|collapse|separate|[xytrblse](-.*)?|spacing-.*)$/;
  if (colour && !notAColour.test(colour[2])) return [`${colour[1]} colour`, colour[2]];
  return /^border(-[xytrblse])?(-[1-9]\d*)?$/.test(sets) ? ["border", true] : undefined;
};
// The marks a run of class names draws while the keyboard is on the element: under focus alone, and
// under focus while the element is also chosen (ticked, open), where that changes a mark. A mark
// counts when focus is what draws it; a ring without a colour of its own takes the text's (undefined).
const focusMarks = (names, theme) => {
  const rules = names.flatMap((name, at) => {
    const { when, sets } = parts(name);
    const part = markPart(sets);
    return part && !when.map(stateOf).includes("elsewhere") ? [{ part: part[0], value: part[1], when, at }] : [];
  });
  const focused = [...new Set(rules.flatMap((rule) => rule.when.filter(focusOn)))];
  if (focused.length === 0) return [];
  const alsoChosen = new Set(rules.flatMap((rule) => rule.when.filter((one) => stateOf(one) === "chosen")));
  return [[], ...[...alsoChosen].map((one) => [one])].map((extra) => {
    const held = [...focused, ...extra];
    const applying = rules.filter((rule) =>
      rule.when.every((one) => (one === "dark" ? isDark(theme) : held.includes(one))),
    );
    const top = (part) =>
      applying
        .filter((rule) => rule.part === part)
        .reduce((best, rule) => (!best || outweighs(rule, best) ? rule : best), undefined);
    const byFocus = (rule) => Boolean(rule?.value) && rule.when.some(focusOn);
    const marks = [];
    if (byFocus(top("ring"))) marks.push(top("ring colour")?.value);
    // `outline-none` clears the style every outline width draws with, on the same element too.
    if (byFocus(top("outline")) && !top("no outline")) marks.push(top("outline colour")?.value ?? outlineOfAll);
    // A border colour shows where there is a border.
    if (byFocus(top("border colour")) && top("border")?.value) marks.push(top("border colour").value);
    return { extra, marks };
  });
};
// The class strings of each `cva(…)` call: the base, and the variants that are laid on it.
const recipes = (source) => {
  const found = [];
  for (let at = source.indexOf("cva("); at >= 0; at = source.indexOf("cva(", at + 1)) {
    let depth = 0;
    let end = at + 3;
    for (; end < source.length; end += 1) {
      if (source[end] === "(") depth += 1;
      else if (source[end] === ")") {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    const [base, ...variants] = [...source.slice(at, end).matchAll(/"([^"\n]*)"/g)].map((match) => match[1]);
    if (base) found.push({ base, variants });
  }
  return found;
};

for (const theme of looks) {
  test(`the mark that keyboard focus draws stands out in the ${theme} theme`, () => {
    const src = join(here, "..");
    const rows = Object.values(backdrops(theme));
    const faint = new Set();
    let checked = 0;
    const judge = (where, shown, names) => {
      for (const { extra, marks } of focusMarks(names, theme)) {
        if (marks.length === 0) continue;
        const colours = marks.map((value) => {
          const [name, share] = (value ?? "").split("/");
          const colour = colourOf(theme, name);
          return colour && { colour: colour.colour, alpha: colour.alpha * (share ? Number(share) / 100 : 1) };
        });
        if (colours.includes(undefined)) continue;

        checked += 1;
        // The strongest of its marks is the one that has to show.
        const best = Math.max(
          ...colours.map(({ colour, alpha }) =>
            Math.min(...rows.map((row) => contrast(over(colour, alpha, row), row))),
          ),
        );
        if (best < AA_MARK) {
          const state = extra.length > 0 ? ` when ${extra.join(" and ")}` : "";
          faint.add(
            `${where}: ${shown} marks focus with ${marks.join(", ")} at ${best.toFixed(2)}:1, below ${AA_MARK}:1${state}`,
          );
        }
      }
    };
    for (const file of screens(src)) {
      const source = readFileSync(file, "utf8");
      const where = relative(src, file);
      for (const classes of classStrings(source)) judge(where, `"${classes}"`, namesOf(classes));
      // A variant can outweigh what its base writes for focus, so each is judged on its base too.
      for (const { base, variants } of recipes(source)) {
        for (const variant of variants) judge(where, `"${variant}" on its base`, namesOf(`${base} ${variant}`));
      }
    }
    assert.ok(checked > 0, "the screens draw marks for keyboard focus");
    assert.deepEqual([...faint], [], `too faint in the ${theme} theme`);
  });
}

// --- the item a list points at ---
// A menu, a list of choices and a search list show where the keyboard is on one of their items. The
// item takes the focus itself (`focus:`), or the list names it (`data-highlighted`, and
// `data-selected` in the command list). A tint of the row does not show that by itself.
const pointsAt = (condition) => /^(focus|data-highlighted|data-selected)$/.test(condition);
// What a run of class names shows at each moment a list points at its element: the fill, and the
// marks (ring, outline, border) that pointing at it draws.
const pointedAt = (names, theme) => {
  const rules = names.flatMap((name, at) => {
    const { when, sets } = parts(name);
    if (when.map(stateOf).includes("elsewhere")) return [];
    const part = markPart(sets);
    if (part) return [{ part: part[0], value: part[1], when, at }];
    const fill = /^bg-(.+)$/.exec(sets)?.[1];
    return fill && !notColour.bg.test(fill) ? [{ part: "fill", value: fill, when, at }] : [];
  });
  // A moment is the conditions of one rule that tints the element when the list points at it.
  const moments = new Map();
  for (const rule of rules) {
    if (rule.part !== "fill" || !rule.when.some(pointsAt)) continue;
    const held = rule.when.filter((one) => one !== "dark");
    moments.set([...held].sort().join(" "), held);
  }
  return [...moments.values()].map((moment) => {
    // An item that holds the focus is under keyboard focus too.
    const held = moment.includes("focus") ? [...moment, "focus-visible"] : moment;
    const applying = rules.filter((rule) =>
      rule.when.every((one) => (one === "dark" ? isDark(theme) : held.includes(one))),
    );
    const top = (part) =>
      applying
        .filter((rule) => rule.part === part)
        .reduce((best, rule) => (!best || outweighs(rule, best) ? rule : best), undefined);
    const byPointing = (...found) => found.some((rule) => rule?.when.some((one) => pointsAt(one) || focusOn(one)));
    const marks = [];
    if (top("ring")?.value && byPointing(top("ring"), top("ring colour"))) marks.push(top("ring colour")?.value);
    if (top("outline")?.value && !top("no outline") && byPointing(top("outline"), top("outline colour"))) {
      marks.push(top("outline colour")?.value ?? outlineOfAll);
    }
    if (top("border")?.value && byPointing(top("border colour"))) marks.push(top("border colour").value);
    return { moment, fill: top("fill").value, marks };
  });
};

for (const theme of looks) {
  test(`the item a list points at is marked in the ${theme} theme, not only tinted`, () => {
    const src = join(here, "..");
    const rows = Object.values(backdrops(theme));
    const tintedOnly = new Set();
    let checked = 0;
    // How far a colour laid on a row stands out from that row, on the row where it shows least.
    const shows = (value) => {
      const [name, share] = (value ?? "").split("/");
      const colour = /^[a-z][a-z0-9-]*$/.test(name) ? colourOf(theme, name) : undefined;
      if (!colour) return undefined;
      const alpha = colour.alpha * (share ? Number(share) / 100 : 1);
      return Math.min(...rows.map((row) => contrast(over(colour.colour, alpha, row), row)));
    };
    for (const file of screens(src)) {
      for (const classes of classStrings(readFileSync(file, "utf8"))) {
        for (const { moment, fill, marks } of pointedAt(namesOf(classes), theme)) {
          const seen = [fill, ...marks].map(shows);
          if (seen.includes(undefined)) continue;

          checked += 1;
          const best = Math.max(...seen);
          if (best < AA_MARK) {
            const drawn = marks.length > 0 ? `${fill} and ${marks.join(", ")}` : `${fill} alone`;
            tintedOnly.add(
              `${relative(src, file)}: "${classes}" shows ${moment.join(" and ")} with ${drawn} at ${best.toFixed(2)}:1, below ${AA_MARK}:1`,
            );
          }
        }
      }
    }
    assert.ok(checked > 0, "the screens have lists that point at an item");
    assert.deepEqual([...tintedOnly], [], `only a tint in the ${theme} theme`);
  });
}

for (const theme of looks) {
  test(`the focus colours stand out from every surface of the ${theme} theme`, () => {
    const of = (name) => linear(token(theme, name));
    const surfaces = { ...backdrops(theme), "a menu": of("popover") };
    const faint = [];
    const judge = (name, places) => {
      for (const [where, surface] of Object.entries(places)) {
        const ratio = contrast(of(name), surface);
        if (ratio < AA_MARK) faint.push(`--${name} on ${where}: ${ratio.toFixed(2)}:1`);
      }
    };
    judge("ring", { ...surfaces, "the sidebar": of("sidebar") });
    judge("sidebar-ring", { "the sidebar": of("sidebar") });
    // What a red button and a red menu entry are marked with.
    judge("destructive", surfaces);
    assert.deepEqual(faint, [], `below ${AA_MARK}:1`);
  });
}

for (const theme of looks) {
  test(`the ${theme} theme's own colours are readable where they are written`, () => {
    const of = (name) => linear(token(theme, name));
    const text = (name) => colourOf(theme, name, "text").colour;
    const surfaces = { ...backdrops(theme), "a menu": of("popover") };
    const faint = [];
    const judge = (name, where, ink, surface) => {
      const ratio = contrast(ink, surface);
      if (ratio < AA) faint.push(`${name} on ${where}: ${ratio.toFixed(2)}:1`);
    };
    for (const name of ["foreground", ...textTokens]) {
      for (const [where, surface] of Object.entries(surfaces)) judge(name, where, text(name), surface);
    }
    // The name of the product stands on the sidebar in the colour of secondary text.
    for (const name of ["sidebar-foreground", "muted-foreground"]) {
      judge(name, "the sidebar", text(name), of("sidebar"));
    }
    // Each fill, with the text colour made for it.
    for (const base of ["primary", "secondary", "accent", "sidebar-primary", "sidebar-accent"]) {
      judge(`${base}-foreground`, base, of(`${base}-foreground`), of(base));
    }
    // A field and an outlined button of the dark theme are filled with a part of the input colour, or of
    // the fill that a preset names beside it.
    if (isDark(theme)) {
      const input = colourOf(theme, "input", "fill");
      for (const share of [0.3, 0.5]) {
        const field = over(input.colour, input.alpha * share, of("card"));
        for (const name of ["foreground", "muted-foreground"]) judge(name, `input/${share * 100}`, text(name), field);
      }
    }
    assert.deepEqual(faint, [], `below ${AA}:1`);
  });
}

// A chosen row, and one under the pointer, holds texts in colours of their own: a time, a status. They
// are chosen to be read on `muted`. `accent` is a strong colour in some presets, made for one text colour only.
test("a screen tints its rows with muted, not with the colour that highlights a menu entry", () => {
  const src = join(here, "..");
  const strong = [];
  for (const file of screens(src)) {
    const where = relative(src, file);
    if (/^components\/(ui|calendar)\//.test(where)) continue;
    for (const name of readFileSync(file, "utf8").match(/[\w\-[\]=:!&>]*\bbg-accent\b[/\d]*/g) ?? []) {
      strong.push(`${where}: ${name}`);
    }
  }
  assert.deepEqual(strong, []);
});

// `accent-foreground` is chosen to be read on `accent`, and so on. A colour preset may make it the
// colour of the plain surface, so it may only be written where that fill is drawn as well.
test("a text colour made for a fill is written only together with that fill", () => {
  const src = join(here, "..");
  // `hover:[&>svg]:text-…`: `[&>svg]` says whose colour it is, `hover` says when.
  const whenOf = (conditions) => conditions.filter((condition) => !/^(\[&.*\]|\*{1,2}|dark)$/.test(condition));
  const stray = [];
  let checked = 0;
  for (const file of screens(src)) {
    for (const classes of classStrings(readFileSync(file, "utf8"))) {
      const names = classes.split(" ").map((name) => {
        const parts = name.replace(/^!|!$/g, "").split(/:(?![^[]*\])/);
        return { name, bare: parts.at(-1), when: whenOf(parts.slice(0, -1)) };
      });
      for (const { name, bare, when } of names) {
        const base = /^text-((?:sidebar-)?(?:primary|secondary|accent))-foreground$/.exec(bare)?.[1];
        if (!base) continue;
        checked += 1;
        // `group-focus/item:…`, `peer-hover/button:…`: the group or the neighbour draws the fill in that state.
        if (when.some((state) => /^(group|peer)-/.test(state))) continue;
        const filled = names.some(
          (other) => other.bare.split("/")[0] === `bg-${base}` && other.when.every((state) => when.includes(state)),
        );
        if (!filled) stray.push(`${relative(src, file)}: "${classes}" writes ${name} without bg-${base}`);
      }
    }
  }
  assert.ok(checked > 0, "the screens write text colours made for a fill");
  assert.deepEqual(stray, [], "on a plain surface these can be the colour of the surface itself");
});

test("no screen switches the mark of keyboard focus off without drawing another", () => {
  const src = join(here, "..");
  // The kit (components/ui, and the calendar that came with it) may leave the mark to a wrapper,
  // to a part inside, or to the item a list points at. A tint of the background is not a mark.
  const kit = [join("components", "ui"), join("components", "calendar")];
  const bare = [];
  let redrawn = 0;
  for (const file of screens(src).filter((path) => !kit.some((folder) => relative(src, path).startsWith(folder)))) {
    for (const classes of classStrings(readFileSync(file, "utf8"))) {
      const names = namesOf(classes).map(parts);
      const forFocus = names.filter(({ when }) => when.some(focusOn));
      const off =
        forFocus.some(({ sets }) => sets === "ring-0") ||
        names.some(
          ({ when, sets }) =>
            /^outline-(none|hidden)$/.test(sets) && when.every((one) => one === "dark" || focusOn(one)),
        );
      if (!off) continue;
      const drawn = forFocus.some(({ sets }) => {
        const [part, value] = markPart(sets) ?? [];
        return (
          ((part === "ring" || part === "outline") && value) || part === "border colour" || /^underline$/.test(sets)
        );
      });
      if (drawn) redrawn += 1;
      else bare.push(`${relative(src, file)}: "${classes}"`);
    }
  }
  assert.ok(redrawn > 0, "some screens replace the outline with a mark of their own");
  assert.deepEqual(bare, [], "these switch the focus ring or outline off and draw nothing in its place");
});
