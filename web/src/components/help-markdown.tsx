"use client";

import * as React from "react";

import Link from "next/link";

import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";

import { MermaidDiagram } from "@/components/mermaid-diagram";
import { type HelpDoc, type HelpHeading, helpDocUrl, resolveHelpImage, resolveHelpLink } from "@/lib/help-docs";

const LINK = "text-primary underline underline-offset-2";
const HEADING: Record<"h1" | "h2" | "h3" | "h4", string> = {
  h1: "scroll-mt-4 font-semibold text-2xl tracking-tight",
  h2: "scroll-mt-4 mt-10 border-b pb-2 font-semibold text-xl",
  h3: "scroll-mt-4 mt-7 font-semibold text-base",
  h4: "scroll-mt-4 mt-5 font-medium text-sm",
};

// Renders one guide. Unlike the compact chat Markdown, this keeps document-sized
// headings with GitHub-style anchors, shows the copied screenshots, draws Mermaid
// diagrams and keeps links between guides inside the help page.
export function HelpMarkdown({
  text,
  headings,
  docs,
  diagramFallback,
}: {
  text: string;
  headings: readonly HelpHeading[];
  docs: readonly HelpDoc[];
  diagramFallback: string;
}) {
  const components = React.useMemo<Components>(() => {
    const slugs = new Map(headings.map((heading) => [heading.line, heading.slug]));
    const heading = (Tag: "h1" | "h2" | "h3" | "h4"): Components["h1"] =>
      function Heading({ node, children }) {
        return (
          <Tag id={slugs.get(node?.position?.start.line ?? 0)} className={HEADING[Tag]}>
            {children}
          </Tag>
        );
      };
    return {
      h1: heading("h1"),
      h2: heading("h2"),
      h3: heading("h3"),
      h4: heading("h4"),
      p: ({ node, ...p }) => <p className="leading-7" {...p} />,
      ul: ({ node, ...p }) => <ul className="list-disc space-y-1.5 pl-6 leading-7" {...p} />,
      ol: ({ node, ...p }) => <ol className="list-decimal space-y-1.5 pl-6 leading-7" {...p} />,
      strong: ({ node, ...p }) => <strong className="font-semibold" {...p} />,
      em: ({ node, ...p }) => <em className="text-muted-foreground" {...p} />,
      hr: () => <hr className="my-6 border-border" />,
      blockquote: ({ node, ...p }) => (
        <blockquote className="space-y-2 rounded-md border-primary/50 border-l-4 bg-muted/40 px-4 py-3" {...p} />
      ),
      a: ({ href = "", children }) => {
        const target = resolveHelpLink(href, docs);
        if (target.kind === "anchor") {
          return (
            <a href={`#${encodeURIComponent(target.hash)}`} className={LINK}>
              {children}
            </a>
          );
        }
        if (target.kind === "doc") {
          return (
            <Link href={helpDocUrl(target.id, target.hash)} className={LINK}>
              {children}
            </Link>
          );
        }
        if (target.kind === "external") {
          return (
            <a href={target.href} className={LINK} target="_blank" rel="noreferrer noopener">
              {children}
            </a>
          );
        }
        // A repository file that is not part of the in-app help: keep the words, drop the link.
        return <span>{children}</span>;
      },
      img: ({ src, alt = "" }) => {
        const url = typeof src === "string" ? resolveHelpImage(src) : null;
        if (!url) {
          return alt ? <span className="text-muted-foreground">[{alt}]</span> : null;
        }
        return (
          <a href={url} target="_blank" rel="noreferrer" className="my-2 block">
            {/* biome-ignore lint/performance/noImgElement: a static-export screenshot, nothing for next/image to optimise */}
            <img src={url} alt={alt} loading="lazy" className="h-auto max-w-full rounded-lg border shadow-sm" />
          </a>
        );
      },
      pre: ({ node, children }) => {
        const code = node?.children[0];
        if (code?.type === "element" && code.tagName === "code") {
          const classes = code.properties?.className;
          if (Array.isArray(classes) && classes.includes("language-mermaid")) {
            const source = code.children.map((child) => (child.type === "text" ? child.value : "")).join("");
            return <MermaidDiagram code={source} fallbackNote={diagramFallback} />;
          }
        }
        return <pre className="overflow-auto rounded-md bg-muted/70 p-3 text-xs leading-relaxed">{children}</pre>;
      },
      code: ({ node, className, children, ...rest }) =>
        /language-/.test(className || "") ? (
          <code className={`font-mono text-xs ${className}`} {...rest}>
            {children}
          </code>
        ) : (
          <code className="break-all rounded bg-muted px-1 py-0.5 font-mono text-[0.85em]" {...rest}>
            {children}
          </code>
        ),
      table: ({ node, ...p }) => (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-sm" {...p} />
        </div>
      ),
      th: ({ node, ...p }) => (
        <th className="border border-border bg-muted/60 px-3 py-2 text-left font-medium" {...p} />
      ),
      td: ({ node, ...p }) => <td className="border border-border px-3 py-2 align-top leading-6" {...p} />,
    };
  }, [headings, docs, diagramFallback]);

  return (
    <div className="min-w-0 space-y-4 text-sm [&>*:first-child]:mt-0">
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>
        {text}
      </ReactMarkdown>
    </div>
  );
}
