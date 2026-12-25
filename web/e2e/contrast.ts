import type { Locator } from "@playwright/test";

// WCAG AA for text of ordinary size.
export const AA = 4.5;
// WCAG AA for an icon, and for text of 24px and up.
export const AA_LARGE = 3;

// The contrast ratio of an element's text against what is drawn behind it, as the
// browser paints it. The colours are read back from a canvas, so any CSS colour
// syntax works, and a see-through background is laid over the ones behind it.
export const textContrast = (element: Locator): Promise<number> =>
  element.evaluate((el) => {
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

    // The backgrounds from the element outwards, up to the first solid one.
    const layers: ReturnType<typeof painted>[] = [];
    for (let at: Element | null = el; at; at = at.parentElement) {
      const layer = painted(getComputedStyle(at).backgroundColor);
      if (layer.alpha === 0) continue;
      layers.push(layer);
      if (layer.alpha === 1) break;
    }
    let behind = [255, 255, 255];
    for (const layer of layers.reverse()) {
      behind = behind.map((v, i) => layer.rgb[i] * layer.alpha + v * (1 - layer.alpha));
    }

    const luminance = (rgb: number[]) => {
      const [r, g, b] = rgb.map((v) => {
        const c = v / 255;
        return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const [light, dark] = [luminance(painted(getComputedStyle(el).color).rgb), luminance(behind)].sort((a, b) => b - a);
    return (light + 0.05) / (dark + 0.05);
  });
