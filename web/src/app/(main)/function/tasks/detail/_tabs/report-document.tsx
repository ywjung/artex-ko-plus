import ReactMarkdown, { type Components, type ExtraProps } from "react-markdown";
import remarkGfm from "remark-gfm";

import { headingSlug } from "@/lib/help-docs";

// The report as a page of its own, to keep or to print: the server's Markdown
// document (report/report.go), laid out. What the findings hold came from the
// target, so the page runs no script and loads nothing.

const STYLE = `
@page { size: A4; margin: 16mm 14mm; }
* { box-sizing: border-box; }
body { max-width: 900px; margin: 32px auto; padding: 0 20px; color: #1a1a1a; background: #fff;
  font: 14px/1.7 "Apple SD Gothic Neo", "Malgun Gothic", "Noto Sans KR", system-ui, sans-serif;
  overflow-wrap: anywhere; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
h1 { font-size: 24px; line-height: 1.35; margin: 0 0 16px; }
h2 { font-size: 19px; margin: 40px 0 12px; padding-bottom: 6px; border-bottom: 2px solid #1a1a1a; }
h3 { font-size: 16.5px; line-height: 1.45; margin: 36px 0 10px; padding-top: 14px; border-top: 1px solid #ccc; }
h2 + h3 { margin-top: 0; padding-top: 0; border-top: 0; }
h4 { font-size: 14.5px; margin: 22px 0 6px; }
h5, h6 { font-size: 14px; margin: 16px 0 4px; }
p { margin: 8px 0; }
ul, ol { margin: 8px 0; padding-left: 22px; }
li { margin: 3px 0; }
a { color: #1b5fae; }
hr { border: 0; border-top: 1px solid #ddd; margin: 18px 0; }
blockquote { margin: 10px 0; padding: 2px 12px; border-left: 3px solid #ccc; color: #555; }
code { font: 12.5px/1.6 ui-monospace, Menlo, Consolas, monospace; background: #f2f3f5; border-radius: 3px; padding: 1px 4px; }
pre { margin: 8px 0; padding: 10px 12px; background: #f6f7f8; border: 1px solid #e1e3e6; border-radius: 5px; white-space: pre-wrap; }
pre code { background: none; padding: 0; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 13px; }
th, td { border: 1px solid #d5d8dc; padding: 5px 8px; text-align: left; vertical-align: top; }
th { background: #f2f3f5; }
th, td.short { white-space: nowrap; }
.level { display: inline-block; padding: 0 7px; border-radius: 4px; font-size: .86em; font-weight: 600; line-height: 1.6;
  white-space: nowrap; color: #fff; background: #5d6672; }
.level.critical { background: #7a1fa2; }
.level.high { background: #c62f30; }
.level.medium { background: #8f5a00; }
.level.low { background: #1b62b5; }
h3 .level { margin-right: 2px; }
@media print {
  body { max-width: none; margin: 0; padding: 0; font-size: 10.5pt; line-height: 1.6; }
  h2, h3, h4, h5, h6 { break-after: avoid; }
  tr, li { break-inside: avoid; }
  thead { display: table-header-group; }
  a { color: inherit; text-decoration: none; }
}
`;

const SHORT_CELL = 10; // letters a table cell keeps on one line

const LEVELS: Record<string, string> = {
  심각: "critical",
  높음: "high",
  중간: "medium",
  낮음: "low",
  미평가: "unknown",
};

type Node = ExtraProps["node"] | { type: string; value?: string; children?: Node[] };

function textOf(node: Node): string {
  if (!node) return "";
  if ("value" in node && node.value !== undefined) return node.value;
  return "children" in node ? (node.children ?? []).map((child) => textOf(child as Node)).join("") : "";
}

const Level = ({ name }: { name: string }) => <span className={`level ${LEVELS[name]}`}>{name}</span>;

const components: Components = {
  // "3. [높음] 이름", which the list at the top points to
  h3: ({ node, children }) => {
    const text = textOf(node);
    const finding = /^(\d+\.) \[(.+?)\] (.*)$/.exec(text);
    return (
      <h3 id={headingSlug(text)}>
        {finding && LEVELS[finding[2]] ? (
          <>
            {finding[1]} <Level name={finding[2]} /> {finding[3]}
          </>
        ) : (
          children
        )}
      </h3>
    );
  },
  td: ({ node, children, style }) => {
    const text = textOf(node);
    return (
      <td style={style} className={text.length <= SHORT_CELL ? "short" : undefined}>
        {LEVELS[text] ? <Level name={text} /> : children}
      </td>
    );
  },
  // A picture would be fetched from wherever the text says.
  img: ({ src, alt }) => (
    <span>
      [{alt || "그림"}: {typeof src === "string" ? src : ""}]
    </span>
  ),
};

export async function reportPage(markdown: string, title: string): Promise<string> {
  const { renderToStaticMarkup } = await import("react-dom/server");
  const page = (
    <html lang="ko">
      <head>
        <meta charSet="utf-8" />
        <meta httpEquiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{title}</title>
        {/* biome-ignore lint/security/noDangerouslySetInnerHtml: the constant above, which React would escape */}
        <style dangerouslySetInnerHTML={{ __html: STYLE }} />
      </head>
      <body>
        <ReactMarkdown remarkPlugins={[remarkGfm]} components={components}>
          {markdown}
        </ReactMarkdown>
      </body>
    </html>
  );
  return `<!DOCTYPE html>${renderToStaticMarkup(page)}\n`;
}
