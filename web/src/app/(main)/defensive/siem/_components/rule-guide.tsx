"use client";

import * as React from "react";

import { useTranslations } from "next-intl";

import { HelpLink } from "@/components/help-link";
import type { SiemAnomalyKind, SiemIncident, SiemRuleAbout } from "@/lib/siem-api";
import { GUIDE_PARTS, incidentGuides, type RuleGuide, type RuleGuideKey } from "@/lib/siem-guide";

function Part({ title, lines }: { title: string; lines: string[] }) {
  return (
    <div className="min-w-0">
      <p className="font-medium">{title}</p>
      <ul className="mt-1 list-disc space-y-1 pl-4 text-muted-foreground">
        {lines.map((line) => (
          <li key={line} className="break-words">
            {line}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Parts({ of }: { of: `rules.${RuleGuideKey}` | `anomalies.${SiemAnomalyKind}` }) {
  const t = useTranslations("siem.guide");
  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
      {GUIDE_PARTS.map((part) => (
        <Part key={part} title={t(part)} lines={t.raw(`${of}.${part}`) as string[]} />
      ))}
    </div>
  );
}

// The same for an anomaly, by its kind; closed until asked for.
export function AnomalyGuide({ kind }: { kind: SiemAnomalyKind }) {
  const t = useTranslations("siem.guide");
  return (
    <details className="mt-1 text-[11px]">
      <summary className="cursor-pointer text-muted-foreground">{t("title")}</summary>
      <div className="pt-1.5 pb-1">
        <Parts of={`anomalies.${kind}`} />
      </div>
    </details>
  );
}

function Guide({ guide }: { guide: RuleGuide }) {
  const t = useTranslations("siem.guide");
  const { key, about } = guide;
  if (key) return <Parts of={`rules.${key}`} />;
  return (
    <div className="flex flex-col gap-2">
      <p className="text-muted-foreground">{t("written")}</p>
      {about?.description ? <p className="whitespace-pre-wrap break-words">{about.description}</p> : null}
      {about?.false_positives?.length ? <Part title={t("benign")} lines={about.false_positives} /> : null}
    </div>
  );
}

// What to check, how to stop it and when it is a false positive, for each of
// the incident's rules; the one that got furthest is open.
export function IncidentGuides({
  incident,
  about,
  ruleName,
}: {
  incident: SiemIncident;
  about?: Record<string, SiemRuleAbout>;
  ruleName: (name: string) => string;
}) {
  const t = useTranslations("siem.guide");
  const guides = incidentGuides(incident, about);
  const [closed, setClosed] = React.useState<Record<string, boolean>>({});
  if (!guides.length) return null;
  return (
    <section aria-label={t("title")} className="text-[11px]">
      <p className="flex items-center gap-1 text-muted-foreground">
        {t("title")}
        <HelpLink doc="opensearch-siem" section="규칙별-대응-안내" />
      </p>
      <div className="mt-1 flex flex-col gap-1">
        {guides.map((guide, n) => (
          <details
            key={guide.rule}
            open={!(closed[guide.rule] ?? n > 0)}
            onToggle={(event) => {
              const now = !event.currentTarget.open;
              setClosed((prev) => ({ ...prev, [guide.rule]: now }));
            }}
            className="rounded-md border px-2 py-1.5"
          >
            <summary className="cursor-pointer break-words font-medium" title={guide.rule}>
              {ruleName(guide.rule)}
            </summary>
            <div className="pt-2 pb-1">
              <Guide guide={guide} />
            </div>
          </details>
        ))}
      </div>
    </section>
  );
}
