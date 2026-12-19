"use client";

import * as React from "react";

// Draws one Mermaid diagram from a guide. The library is large, so it is loaded
// only when a diagram is on screen; if it cannot draw, the source is shown instead.
export function MermaidDiagram({ code, fallbackNote }: { code: string; fallbackNote: string }) {
  const id = React.useId().replace(/[^A-Za-z0-9]/g, "");
  const target = React.useRef<HTMLDivElement>(null);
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
          fontFamily: "inherit",
        });
        const { svg } = await mermaid.render(`help-diagram-${id}-${dark ? "d" : "l"}`, code);
        if (live && target.current) {
          // Mermaid sanitises the SVG it returns (securityLevel "strict").
          target.current.innerHTML = svg;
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
    <div
      ref={target}
      className="my-4 flex min-h-24 justify-center overflow-x-auto rounded-lg border bg-card p-4 [&_svg]:h-auto [&_svg]:max-w-full"
    />
  );
}
