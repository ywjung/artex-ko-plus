import type { Locator } from "@playwright/test";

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
