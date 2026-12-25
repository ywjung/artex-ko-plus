import type { Locator, Page } from "@playwright/test";

// WCAG AA for text of ordinary size.
export const AA = 4.5;
// WCAG AA for an icon, and for text of 24px and up.
export const AA_LARGE = 3;
// WCAG AA for the mark that shows which control the keyboard is on.
export const AA_MARK = 3;

// A contrast ratio as the browser paints it. The colours are read back from a canvas, so any
// CSS colour syntax works, and a see-through colour is laid over the ones behind it.
const measure = (element: Locator, what: "text" | "focus mark"): Promise<number> =>
  element.evaluate(async (el, asked) => {
    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("no 2d canvas");
    const painted = (colour: string) => {
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = colour;
      ctx.fillRect(0, 0, 1, 1);
      const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
      return { rgb: [r, g, b], alpha: a / 255 };
    };
    const laid = (top: ReturnType<typeof painted>, under: number[]) =>
      under.map((v, i) => top.rgb[i] * top.alpha + v * (1 - top.alpha));
    // The backgrounds from an element outwards, up to the first solid one.
    const behind = (from: Element | null) => {
      const layers: ReturnType<typeof painted>[] = [];
      for (let at = from; at; at = at.parentElement) {
        const layer = painted(getComputedStyle(at).backgroundColor);
        if (layer.alpha === 0) continue;
        layers.push(layer);
        if (layer.alpha === 1) break;
      }
      return layers.reverse().reduce((under, layer) => laid(layer, under), [255, 255, 255]);
    };
    const luminance = (rgb: number[]) => {
      const [r, g, b] = rgb.map((v) => {
        const c = v / 255;
        return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const ratio = (one: number[], other: number[]) => {
      const [light, dark] = [luminance(one), luminance(other)].sort((a, b) => b - a);
      return (light + 0.05) / (dark + 0.05);
    };

    const style = getComputedStyle(el);
    if (asked === "text") return ratio(painted(style.color).rgb, behind(el));

    // The mark fades in.
    await Promise.all(el.getAnimations().map((fade) => fade.finished));
    const marks: string[] = [];
    if (style.outlineStyle !== "none" && Number.parseFloat(style.outlineWidth) > 0) marks.push(style.outlineColor);
    if (style.borderTopStyle !== "none" && Number.parseFloat(style.borderTopWidth) > 0)
      marks.push(style.borderTopColor);
    // A ring is a shadow that only spreads: "<colour> 0px 0px 0px 2px".
    for (const shadow of style.boxShadow.split(/,(?![^(]*\))/)) {
      const ring = /^(.+?) 0px 0px 0px ([\d.]+)px(?: inset)?$/.exec(shadow.trim());
      if (ring && Number(ring[2]) > 0) marks.push(ring[1]);
    }
    const around = behind(el.parentElement);
    return Math.max(1, ...marks.map((mark) => ratio(laid(painted(mark), around), around)));
  }, what);

// The contrast of an element's text against what is drawn behind it.
export const textContrast = (element: Locator): Promise<number> => measure(element, "text");

// The contrast of the mark that keyboard focus draws on an element (an outline, a ring, or the colour
// its border takes) against what lies around the element: 1 when it draws none. The element must have
// the focus, reached with the keyboard: a control the pointer puts the focus on shows no mark.
export const focusMarkContrast = (element: Locator): Promise<number> => measure(element, "focus mark");

// The colour schemes a user can choose: the default colours and the presets, in both themes.
export const LOOKS = ["default", "soft-pop", "brutalist", "tangerine"].flatMap((preset) =>
  (["light", "dark"] as const).map((theme) => ({ preset, theme })),
);
export const wear = (page: Page, url: string | undefined, { preset, theme }: (typeof LOOKS)[number]) =>
  page.context().addCookies([
    { name: "theme_mode", value: theme, url },
    { name: "theme_preset", value: preset, url },
  ]);

// The texts on the page that are too dim to read, each with its contrast: 4.5:1 is asked of ordinary
// text, 3:1 of large text. The labels of a chart or a graph count, and so does the hint in an empty
// field. A control that cannot be used is left out: it is faint on purpose.
export const dimTexts = (page: Page): Promise<string[]> =>
  page.evaluate(async () => {
    const passing = document.getAnimations().filter((one) => one.effect?.getComputedTiming().iterations !== Infinity);
    await Promise.all(passing.map((one) => one.finished.catch(() => undefined)));
    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("no 2d canvas");
    const painted = (colour: string) => {
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = colour;
      ctx.fillRect(0, 0, 1, 1);
      const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
      return { rgb: [r, g, b], alpha: a / 255 };
    };
    const luminance = (rgb: number[]) => {
      const [r, g, b] = rgb.map((v) => {
        const c = v / 255;
        return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };

    const dim = new Set<string>();
    const judge = (text: string, el: Element, colour: string) => {
      if (el.closest("script, style, .sr-only, :disabled, [aria-disabled=true], [data-disabled]")) return;
      const style = getComputedStyle(el);
      const { width, height } = el.getBoundingClientRect();
      if (width < 2 || height < 2 || style.visibility !== "visible") return;

      const ink = painted(colour);
      const layers: ReturnType<typeof painted>[] = [];
      let opacity = 1;
      for (let at: Element | null = el; at; at = at.parentElement) {
        const around = getComputedStyle(at);
        opacity *= Number(around.opacity);
        if (layers.at(-1)?.alpha === 1) continue;
        const layer = painted(around.backgroundColor);
        if (layer.alpha > 0) layers.push(layer);
      }
      if (opacity === 0) return; // not shown: a message behind a newer one
      const under = layers.reduceRight(
        (below, layer) => below.map((v, i) => layer.rgb[i] * layer.alpha + v * (1 - layer.alpha)),
        [255, 255, 255],
      );
      const shown = ink.rgb.map((v, i) => v * ink.alpha * opacity + under[i] * (1 - ink.alpha * opacity));
      const [light, dark] = [luminance(shown), luminance(under)].sort((a, b) => b - a);
      const ratio = (light + 0.05) / (dark + 0.05);
      const size = Number.parseFloat(style.fontSize);
      const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
      if (ratio < (large ? 3 : 4.5)) dim.add(`${text.slice(0, 40)} ${ratio.toFixed(2)}:1`);
    };

    const texts = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let node = texts.nextNode(); node; node = texts.nextNode()) {
      const text = node.textContent?.trim();
      const el = node.parentElement;
      if (!text || !el) continue;
      const style = getComputedStyle(el);
      judge(text, el, el instanceof SVGElement ? style.fill : style.color);
    }
    for (const field of document.querySelectorAll<HTMLInputElement>("input[placeholder], textarea[placeholder]")) {
      if (field.value === "") judge(field.placeholder, field, getComputedStyle(field, "::placeholder").color);
    }
    return [...dim];
  });
