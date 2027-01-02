"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { ArrowDownIcon, ArrowRightIcon, BookOpenIcon, LifeBuoyIcon, RepeatIcon, SearchIcon, XIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { HelpMarkdown } from "@/components/help-markdown";
import { ItemTitle } from "@/components/screen-title";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import helpCases from "@/data/help-cases.json";
import helpDocs from "@/data/help-docs.json";
import helpFlow from "@/data/help-flow.json";
import helpTasks from "@/data/help-tasks.json";
import {
  HELP_ASSET_BASE,
  type HelpCase,
  type HelpDoc,
  type HelpStep,
  type HelpTask,
  helpDocUrl,
  helpHeadings,
  prepareHelpMarkdown,
  searchHelp,
} from "@/lib/help-docs";
import { cn } from "@/lib/utils";

const DOCS: readonly HelpDoc[] = helpDocs;
const TASKS: readonly HelpTask[] = helpTasks;
const CASES: readonly HelpCase[] = helpCases;
const FLOW: readonly HelpStep[] = helpFlow;
const GROUPS = [...new Set(DOCS.map((doc) => doc.group))];

// What a reader does to move a guide, by wheel, touch, scroll bar or keyboard.
const READER_INPUTS = ["wheel", "touchstart", "pointerdown", "keydown"] as const;

type Loaded = { id: string; text: string } | { id: string; error: true };

// The embedded server answers an unknown route with the app shell, so a guide
// that is missing from the build can arrive as HTML.
async function fetchGuide(id: string): Promise<string> {
  const response = await fetch(`${HELP_ASSET_BASE}/${id}.md`);
  if (!response.ok || (response.headers.get("content-type") ?? "").includes("text/html")) {
    throw new Error("missing guide");
  }
  return prepareHelpMarkdown(await response.text());
}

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

function DocCard({ doc }: { doc: HelpDoc }) {
  return (
    <Link
      href={helpDocUrl(doc.id)}
      className="flex flex-col overflow-hidden rounded-lg border bg-card hover:border-primary/60 hover:bg-muted/40"
    >
      {doc.image ? (
        // biome-ignore lint/performance/noImgElement: the static export has no image optimizer
        <img
          src={`${HELP_ASSET_BASE}/guide-images/${doc.image}`}
          alt=""
          className="aspect-video w-full border-b object-cover object-top"
        />
      ) : null}
      <span className="flex gap-3 p-4">
        <BookOpenIcon className="mt-0.5 size-5 shrink-0 text-violet-500" />
        <span className="space-y-1">
          <span className="block font-medium text-sm">{doc.title}</span>
          <span className="block text-muted-foreground text-xs leading-5">{doc.summary}</span>
        </span>
      </span>
    </Link>
  );
}

// The work as a whole, drawn as numbered steps joined by arrows. The arrows sit in
// the gaps of the grid: down between stacked steps, right between steps in a row,
// and none after the step that ends a row.
function FlowSteps() {
  const t = useTranslations("help");
  return (
    <section className="space-y-3">
      <h2 id="help-flow" className="font-semibold text-sm">
        {t("flow")}
      </h2>
      <ol aria-labelledby="help-flow" className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4 2xl:grid-cols-7">
        {FLOW.map((step, index) => (
          <li key={step.title} className="relative">
            <Link
              href={helpDocUrl(step.doc, step.hash)}
              className="flex h-full gap-3 rounded-lg border bg-card p-3 hover:border-primary/60 hover:bg-muted/40 2xl:flex-col"
            >
              <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-primary font-semibold text-primary-foreground text-xs">
                {index + 1}
              </span>
              <span className="min-w-0 space-y-1">
                <span className="block text-[11px] text-muted-foreground leading-4">{step.stage}</span>
                <span className="block font-medium text-sm">{step.title}</span>
                <span className="block text-muted-foreground text-xs leading-5">{step.summary}</span>
              </span>
            </Link>
            {index < FLOW.length - 1 ? (
              <>
                <ArrowDownIcon
                  aria-hidden
                  className="absolute top-full left-1/2 mt-[3px] size-3.5 -translate-x-1/2 text-muted-foreground sm:hidden"
                />
                <ArrowRightIcon
                  aria-hidden
                  className="absolute top-1/2 left-full ml-[3px] hidden size-3.5 -translate-y-1/2 text-muted-foreground sm:block sm:max-lg:[li:nth-child(2n)>&]:hidden lg:max-2xl:[li:nth-child(4n)>&]:hidden"
                />
              </>
            ) : null}
          </li>
        ))}
      </ol>
      <p className="flex items-center gap-2 text-muted-foreground text-xs">
        <RepeatIcon aria-hidden className="size-3.5 shrink-0" />
        {t("flowLoop")}
      </p>
    </section>
  );
}

// The kinds of work the app is used for, each leading to its follow-along steps.
function CaseLinks() {
  const t = useTranslations("help");
  return (
    <section className="space-y-3">
      <h2 id="help-cases" className="font-semibold text-sm">
        {t("cases")}
      </h2>
      <ul aria-labelledby="help-cases" className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-5">
        {CASES.map((item) => (
          <li key={item.title}>
            <Link
              href={helpDocUrl(item.doc, item.hash)}
              className="flex h-full items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm hover:border-primary/60 hover:bg-muted/40"
            >
              <span className="min-w-0 space-y-1">
                <span className="block font-medium">{item.title}</span>
                <span className="block text-muted-foreground text-xs leading-5">{item.summary}</span>
              </span>
              <ArrowRightIcon className="size-4 shrink-0 text-muted-foreground" />
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

function DocIndex() {
  const t = useTranslations("help");
  const [first, ...rest] = GROUPS.map((group) => (
    <section key={group} className="space-y-3">
      <h2 className="font-semibold text-sm">{t(`group.${group}`)}</h2>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {DOCS.filter((doc) => doc.group === group).map((doc) => (
          <DocCard key={doc.id} doc={doc} />
        ))}
      </div>
    </section>
  ));
  return (
    <div className="flex flex-col gap-6 p-4 lg:p-6">
      <p className="max-w-3xl text-muted-foreground text-sm">{t("description")}</p>
      <FlowSteps />
      <CaseLinks />
      {first}
      <section className="space-y-3">
        <h2 className="font-semibold text-sm">{t("tasks")}</h2>
        <ul className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-3">
          {TASKS.map((task) => (
            <li key={task.title}>
              <Link
                href={helpDocUrl(task.doc, task.hash)}
                className="flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm hover:border-primary/60 hover:bg-muted/40"
              >
                {task.title}
                <ArrowRightIcon className="size-4 shrink-0 text-muted-foreground" />
              </Link>
            </li>
          ))}
        </ul>
      </section>
      {rest}
    </div>
  );
}

function DocView({ doc }: { doc: HelpDoc }) {
  const t = useTranslations("help");
  const router = useRouter();
  const [loaded, setLoaded] = React.useState<Loaded | null>(null);
  const article = React.useRef<HTMLElement>(null);
  const columns = React.useRef<HTMLDivElement>(null);
  const height = useFillHeight(columns);

  React.useEffect(() => {
    let live = true;
    setLoaded(null);
    fetchGuide(doc.id)
      .then((text) => {
        if (live) {
          setLoaded({ id: doc.id, text });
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
  // Pictures and diagrams above the section are drawn late and push it down, so the
  // jump is repeated as the text grows, until the reader moves the page.
  React.useEffect(() => {
    if (!text) {
      return;
    }
    let settling = true;
    const keep = () => {
      const section = document.getElementById(currentHash());
      if (settling && section) {
        section.scrollIntoView();
      }
    };
    const go = () => {
      settling = true;
      if (currentHash()) {
        keep();
      } else {
        article.current?.scrollTo(0, 0);
        window.scrollTo(0, 0);
      }
    };
    const stop = () => {
      settling = false;
    };
    const growth = new ResizeObserver(keep);
    for (const part of Array.from(article.current?.children ?? [])) {
      growth.observe(part);
    }
    const first = requestAnimationFrame(go);
    window.addEventListener("hashchange", go);
    for (const input of READER_INPUTS) {
      window.addEventListener(input, stop, { passive: true });
    }
    return () => {
      growth.disconnect();
      cancelAnimationFrame(first);
      window.removeEventListener("hashchange", go);
      for (const input of READER_INPUTS) {
        window.removeEventListener(input, stop);
      }
    };
  }, [text]);

  const sections = headings.filter((heading) => heading.depth === 2 || heading.depth === 3);
  return (
    <div
      ref={columns}
      style={{ height }}
      className="grid grid-cols-1 gap-6 p-4 lg:px-6 lg:pt-6 lg:pb-0 xl:grid-cols-[14rem_minmax(0,1fr)] 2xl:grid-cols-[14rem_minmax(0,1fr)_14rem]"
    >
      <aside className="hidden min-h-0 overflow-y-auto xl:block">
        <DocList activeId={doc.id} />
      </aside>
      <article ref={article} className="min-w-0 lg:min-h-0 lg:overflow-y-auto lg:pr-3 [&>div]:max-w-4xl">
        {/* Without room for the side columns the guide list and the contents move here:
            the pictures need the width more than the contents do. */}
        <div className="mb-4 space-y-2 2xl:hidden">
          <select
            aria-label={t("docs")}
            value={doc.id}
            onChange={(event) => router.push(helpDocUrl(event.target.value))}
            className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm xl:hidden"
          >
            {GROUPS.map((group) => (
              <optgroup key={group} label={t(`group.${group}`)}>
                {DOCS.filter((item) => item.group === group).map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.title}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
          {sections.length ? (
            <details className="rounded-md border px-3 py-2 text-sm">
              <summary className="cursor-pointer font-medium">{t("toc")}</summary>
              <ul className="mt-2 space-y-1">
                {sections.map((section) => (
                  <li key={section.slug} className={section.depth === 3 ? "pl-4" : "font-medium"}>
                    <a
                      href={`#${encodeURIComponent(section.slug)}`}
                      className="block py-0.5 text-muted-foreground text-xs leading-5 hover:text-foreground"
                    >
                      {section.text}
                    </a>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </div>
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
        <aside className="hidden min-h-0 overflow-y-auto 2xl:block">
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

type Corpus = ReadonlyArray<{ id: string; title: string; text: string }>;

// Guides are fetched for searching once, the first time the box is used. One
// that fails to load is left out rather than failing the whole search.
function useHelpCorpus(wanted: boolean): Corpus | null {
  const [corpus, setCorpus] = React.useState<Corpus | null>(null);
  React.useEffect(() => {
    if (!wanted) {
      return;
    }
    let live = true;
    void Promise.all(
      DOCS.map((doc) =>
        fetchGuide(doc.id).then(
          (text) => ({ id: doc.id, title: doc.title, text }),
          () => null,
        ),
      ),
    ).then((loaded) => {
      if (live) {
        setCorpus(loaded.filter((item) => item !== null));
      }
    });
    return () => {
      live = false;
    };
  }, [wanted]);
  return corpus;
}

function SearchResults({ corpus, query, onOpen }: { corpus: Corpus | null; query: string; onOpen: () => void }) {
  const t = useTranslations("help");
  const hits = React.useMemo(() => (corpus ? searchHelp(corpus, query) : []), [corpus, query]);
  if (!corpus) {
    return <p className="p-4 text-muted-foreground text-sm lg:p-6">{t("loading")}</p>;
  }
  if (!hits.length) {
    return <p className="p-4 text-muted-foreground text-sm lg:p-6">{t("searchEmpty", { query })}</p>;
  }
  return (
    <div className="max-w-4xl space-y-3 p-4 lg:p-6">
      <p className="text-muted-foreground text-xs">{t("searchCount", { count: hits.length })}</p>
      <ul className="space-y-2">
        {hits.map((hit) => (
          <li key={`${hit.doc}#${hit.slug}`}>
            <Link
              href={helpDocUrl(hit.doc, hit.slug)}
              onClick={onOpen}
              className="block rounded-lg border bg-card p-3 hover:border-primary/60 hover:bg-muted/40"
            >
              <span className="block font-medium text-sm">{hit.heading || hit.title}</span>
              <span className="block text-muted-foreground text-xs">{hit.title}</span>
              {hit.snippet ? <span className="mt-1 block text-xs leading-5">{hit.snippet}</span> : null}
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

function HelpInner() {
  const t = useTranslations("help");
  const requested = useSearchParams().get("doc") ?? "";
  const doc = DOCS.find((item) => item.id === requested);
  const [query, setQuery] = React.useState("");
  const [searched, setSearched] = React.useState(false);
  const corpus = useHelpCorpus(searched);
  const searching = query.trim().length > 0;
  return (
    <div className="flex flex-1 flex-col">
      <header className="flex flex-wrap items-center gap-3 border-b px-4 py-3 lg:px-6">
        <LifeBuoyIcon className="size-5 text-violet-500" />
        {/* A guide has its own first heading. */}
        {doc ? <p className="font-semibold">{t("title")}</p> : <h1 className="font-semibold">{t("title")}</h1>}
        {doc ? <ItemTitle name={doc.title} /> : null}
        {doc ? (
          <Button asChild variant="ghost" size="sm">
            <Link href="/help">{t("allDocs")}</Link>
          </Button>
        ) : null}
        <div className="relative ml-auto w-full sm:w-72">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            value={query}
            onFocus={() => setSearched(true)}
            onChange={(event) => {
              setSearched(true);
              setQuery(event.target.value);
            }}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                setQuery("");
              }
            }}
            placeholder={t("searchPlaceholder")}
            aria-label={t("searchPlaceholder")}
            className="h-9 px-8 [&::-webkit-search-cancel-button]:hidden"
          />
          {searching ? (
            <button
              type="button"
              onClick={() => setQuery("")}
              aria-label={t("searchClear")}
              title={t("searchClear")}
              className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
            >
              <XIcon className="size-4" />
            </button>
          ) : null}
        </div>
      </header>
      {searching ? (
        <SearchResults corpus={corpus} query={query.trim()} onOpen={() => setQuery("")} />
      ) : doc ? (
        <DocView doc={doc} />
      ) : (
        <DocIndex />
      )}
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
