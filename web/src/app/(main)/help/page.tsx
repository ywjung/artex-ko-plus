"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { BookOpenIcon, LifeBuoyIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { HelpMarkdown } from "@/components/help-markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { SidebarTrigger } from "@/components/ui/sidebar";
import helpDocs from "@/data/help-docs.json";
import { HELP_ASSET_BASE, type HelpDoc, helpDocUrl, helpHeadings, prepareHelpMarkdown } from "@/lib/help-docs";
import { cn } from "@/lib/utils";

const DOCS: readonly HelpDoc[] = helpDocs;
const GROUPS = [...new Set(DOCS.map((doc) => doc.group))];

type Loaded = { id: string; text: string } | { id: string; error: true };

function currentHash(): string {
  const raw = window.location.hash.slice(1);
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

// The app shell clips horizontal overflow, which disables position: sticky. On a
// wide screen the three columns therefore fill the rest of the window and scroll
// on their own, so the guide list and the contents stay beside the text.
function useFillHeight(target: React.RefObject<HTMLElement | null>): number | undefined {
  const [height, setHeight] = React.useState<number>();
  React.useEffect(() => {
    const measure = () => {
      const element = target.current;
      if (!element || !window.matchMedia("(min-width: 1024px)").matches) {
        setHeight(undefined);
        return;
      }
      const top = element.getBoundingClientRect().top + window.scrollY;
      setHeight(Math.max(320, window.innerHeight - top - 36));
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [target]);
  return height;
}

function DocList({ activeId }: { activeId: string }) {
  const t = useTranslations("help");
  return (
    <nav aria-label={t("docs")} className="space-y-4">
      {GROUPS.map((group) => (
        <div key={group} className="space-y-1">
          <p className="px-2 font-medium text-muted-foreground text-xs">{t(`group.${group}`)}</p>
          {DOCS.filter((doc) => doc.group === group).map((doc) => (
            <Link
              key={doc.id}
              href={helpDocUrl(doc.id)}
              aria-current={doc.id === activeId ? "page" : undefined}
              className={cn(
                "block rounded-md px-2 py-1.5 text-sm hover:bg-muted",
                doc.id === activeId ? "bg-muted font-medium" : "text-muted-foreground",
              )}
            >
              {doc.title}
            </Link>
          ))}
        </div>
      ))}
    </nav>
  );
}

function DocIndex() {
  const t = useTranslations("help");
  return (
    <div className="flex flex-col gap-6 p-4 lg:p-6">
      <p className="max-w-3xl text-muted-foreground text-sm">{t("description")}</p>
      {GROUPS.map((group) => (
        <section key={group} className="space-y-3">
          <h2 className="font-semibold text-sm">{t(`group.${group}`)}</h2>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {DOCS.filter((doc) => doc.group === group).map((doc) => (
              <Link
                key={doc.id}
                href={helpDocUrl(doc.id)}
                className="flex gap-3 rounded-lg border bg-card p-4 hover:border-primary/60 hover:bg-muted/40"
              >
                <BookOpenIcon className="mt-0.5 size-5 shrink-0 text-violet-500" />
                <span className="space-y-1">
                  <span className="block font-medium text-sm">{doc.title}</span>
                  <span className="block text-muted-foreground text-xs leading-5">{doc.summary}</span>
                </span>
              </Link>
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}

function DocView({ doc }: { doc: HelpDoc }) {
  const t = useTranslations("help");
  const [loaded, setLoaded] = React.useState<Loaded | null>(null);
  const article = React.useRef<HTMLElement>(null);
  const columns = React.useRef<HTMLDivElement>(null);
  const height = useFillHeight(columns);

  React.useEffect(() => {
    let live = true;
    setLoaded(null);
    fetch(`${HELP_ASSET_BASE}/${doc.id}.md`)
      .then((response) => {
        // The embedded server answers an unknown path with the app shell, so a
        // missing guide arrives as HTML with status 200.
        if (!response.ok || (response.headers.get("content-type") ?? "").includes("text/html")) {
          throw new Error("missing guide");
        }
        return response.text();
      })
      .then((text) => {
        if (live) {
          setLoaded({ id: doc.id, text: prepareHelpMarkdown(text) });
        }
      })
      .catch(() => {
        if (live) {
          setLoaded({ id: doc.id, error: true });
        }
      });
    return () => {
      live = false;
    };
  }, [doc.id]);

  const text = loaded && "text" in loaded ? loaded.text : "";
  const headings = React.useMemo(() => helpHeadings(text), [text]);

  // Go to the section named in the address, or to the top of a newly opened guide.
  // Screenshots above the section load late and push it down, hence the second pass.
  React.useEffect(() => {
    if (!text) {
      return;
    }
    const go = () => {
      const hash = currentHash();
      const section = hash ? document.getElementById(hash) : null;
      if (section) {
        section.scrollIntoView();
      } else if (!hash) {
        article.current?.scrollTo(0, 0);
        window.scrollTo(0, 0);
      }
    };
    const first = requestAnimationFrame(go);
    const second = window.setTimeout(go, 600);
    window.addEventListener("hashchange", go);
    return () => {
      cancelAnimationFrame(first);
      window.clearTimeout(second);
      window.removeEventListener("hashchange", go);
    };
  }, [text]);

  const sections = headings.filter((heading) => heading.depth === 2 || heading.depth === 3);
  return (
    <div
      ref={columns}
      style={{ height }}
      className="grid gap-6 p-4 lg:grid-cols-[14rem_minmax(0,1fr)] lg:px-6 lg:pt-6 lg:pb-0 xl:grid-cols-[14rem_minmax(0,1fr)_14rem]"
    >
      <aside className="hidden lg:block lg:min-h-0 lg:overflow-y-auto">
        <DocList activeId={doc.id} />
      </aside>
      <article ref={article} className="min-w-0 lg:min-h-0 lg:overflow-y-auto lg:pr-3 [&>div]:max-w-4xl">
        {loaded === null ? <p className="text-muted-foreground text-sm">{t("loading")}</p> : null}
        {loaded && "error" in loaded ? (
          <Alert variant="destructive">
            <AlertDescription>{t("loadError")}</AlertDescription>
          </Alert>
        ) : null}
        {text ? (
          <HelpMarkdown text={text} headings={headings} docs={DOCS} diagramFallback={t("diagramFallback")} />
        ) : null}
      </article>
      {sections.length ? (
        <aside className="hidden min-h-0 overflow-y-auto xl:block">
          <p className="mb-2 font-medium text-muted-foreground text-xs">{t("toc")}</p>
          <ul className="space-y-1 border-l">
            {sections.map((section) => (
              <li key={section.slug}>
                <a
                  href={`#${encodeURIComponent(section.slug)}`}
                  className={cn(
                    "-ml-px block border-transparent border-l py-1 text-muted-foreground text-xs leading-5 hover:border-primary hover:text-foreground",
                    section.depth === 3 ? "pl-6" : "pl-3 font-medium",
                  )}
                >
                  {section.text}
                </a>
              </li>
            ))}
          </ul>
        </aside>
      ) : null}
    </div>
  );
}

function HelpInner() {
  const t = useTranslations("help");
  const requested = useSearchParams().get("doc") ?? "";
  const doc = DOCS.find((item) => item.id === requested);
  return (
    <div className="flex flex-1 flex-col">
      <header className="flex flex-wrap items-center gap-3 border-b px-4 py-3 lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <LifeBuoyIcon className="size-5 text-violet-500" />
        <h1 className="font-semibold">{t("title")}</h1>
        {doc ? (
          <Button asChild variant="ghost" size="sm">
            <Link href="/help">{t("allDocs")}</Link>
          </Button>
        ) : null}
      </header>
      {doc ? <DocView doc={doc} /> : <DocIndex />}
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function HelpPage() {
  return (
    <React.Suspense fallback={null}>
      <HelpInner />
    </React.Suspense>
  );
}
