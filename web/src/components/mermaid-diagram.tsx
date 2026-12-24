"use client";

import * as React from "react";

import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";

// Draws one Mermaid diagram from a guide. The library is large, so it is loaded
// only when a diagram is on screen; if it cannot draw, the source is shown instead.
// A wide diagram is scaled down to the column, so a click opens it at full size.
export function MermaidDiagram({
  code,
  fallbackNote,
  zoomLabel,
}: {
  code: string;
  fallbackNote: string;
  zoomLabel: string;
}) {
  const id = React.useId().replace(/[^A-Za-z0-9]/g, "");
  const target = React.useRef<HTMLButtonElement>(null);
  const [drawn, setDrawn] = React.useState("");
  const [zoomed, setZoomed] = React.useState(false);
  const [dark, setDark] = React.useState(false);
  const [failed, setFailed] = React.useState(false);

  React.useEffect(() => {
    const root = document.documentElement;
    const read = () => setDark(root.classList.contains("dark"));
    read();
    const observer = new MutationObserver(read);
    observer.observe(root, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, []);

  React.useEffect(() => {
    let live = true;
    setFailed(false);
    import("mermaid")
      .then(async ({ default: mermaid }) => {
        mermaid.initialize({
          startOnLoad: false,
          securityLevel: "strict",
          theme: dark ? "dark" : "default",
          // The real name: Mermaid measures labels on a canvas, where "inherit" is
          // no font and falls back to 10px, so boxes and lines come out too small.
          fontFamily: getComputedStyle(document.body).fontFamily,
        });
        const { svg } = await mermaid.render(`help-diagram-${id}-${dark ? "d" : "l"}`, code);
        if (live && target.current) {
          // Mermaid sanitises the SVG it returns (securityLevel "strict").
          target.current.innerHTML = svg;
          setDrawn(svg);
        }
      })
      .catch(() => {
        if (live) {
          setFailed(true);
        }
      });
    return () => {
      live = false;
    };
  }, [code, dark, id]);

  if (failed) {
    return (
      <div className="my-4 space-y-1">
        <p className="text-muted-foreground text-xs">{fallbackNote}</p>
        <pre className="overflow-auto rounded-md bg-muted/70 p-3 text-xs leading-relaxed">{code}</pre>
      </div>
    );
  }
  return (
    <>
      <button
        type="button"
        ref={target}
        onClick={() => setZoomed(true)}
        disabled={!drawn}
        title={zoomLabel}
        aria-label={zoomLabel}
        className="my-4 flex min-h-24 w-full cursor-zoom-in justify-center overflow-x-auto rounded-lg border bg-card p-4 disabled:cursor-default [&_svg]:h-auto [&_svg]:max-w-full"
      />
      <Dialog open={zoomed} onOpenChange={setZoomed}>
        <DialogContent className="max-w-[min(96vw,1400px)] gap-2 p-3 sm:max-w-[min(96vw,1400px)]">
          <DialogTitle className="pr-8 font-medium text-sm">{zoomLabel}</DialogTitle>
          <DialogDescription className="sr-only">{zoomLabel}</DialogDescription>
          {/* The same sanitised SVG, free to take its natural width here. */}
          <div
            ref={(element) => {
              if (element) {
                element.innerHTML = drawn;
              }
            }}
            className="flex justify-center overflow-auto rounded-md border bg-card p-4 [&_svg]:h-auto"
          />
        </DialogContent>
      </Dialog>
    </>
  );
}
