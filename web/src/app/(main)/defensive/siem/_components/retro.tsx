"use client";

import { RadarIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { HelpLink } from "@/components/help-link";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import type { SiemRetro, SiemWatch } from "@/lib/siem-api";

import { stampLabel } from "./parts";

// The detectors are off, or run and still miss requests their rules match:
// nothing else on the screen would say so.
export function DetectorAlert({ watch }: { watch?: SiemWatch }) {
  const t = useTranslations("siem.detector");
  const missed = watch?.missed ?? 0;
  if (!watch || (watch.detectors > 0 && missed === 0)) return null;
  const off = watch.detectors === 0;
  return (
    <Alert variant="destructive" data-testid="siem-detector">
      <RadarIcon />
      <AlertTitle>{off ? t("off") : t("missed", { n: missed.toLocaleString() })}</AlertTitle>
      <AlertDescription className="text-xs">
        <p>
          {off
            ? t("offHint")
            : t("missedHint", {
                rules: (watch.missed_rules ?? []).map((r) => `${r.key} (${r.count.toLocaleString()})`).join(", "),
                time: watch.missed_to ? stampLabel(watch.missed_to) : "—",
              })}{" "}
          <HelpLink doc="opensearch-siem" section="탐지기가-놓친-요청" className="mt-1" />
        </p>
      </AlertDescription>
    </Alert>
  );
}

// Matches no detector reported at the time: found by checking the stored
// logs again with the current rules (securitysource/opensearch_retro.go).
// total, when given, is what count is out of.
export function RetroBadge({ count, total }: { count?: number; total?: number }) {
  const t = useTranslations("siem.detection.retro");
  if (!count) return null;
  return (
    <Badge variant="outline" className="font-normal text-muted-foreground" title={t("title")}>
      {total === undefined || count >= total ? t("badge") : t("badgeSome", { n: count.toLocaleString() })}
    </Badge>
  );
}

// What checking the stored logs again came to, under the detection trend.
export function RetroNote({ retro }: { retro?: SiemRetro }) {
  const t = useTranslations("siem.detection.retro");
  if (!retro) return null;
  let result = t("failed");
  if (retro.rules > 0) {
    const n = retro.count.toLocaleString();
    result = retro.count > 0 ? t("found", { n, rules: retro.rules }) : t("none", { rules: retro.rules });
  }
  return (
    <p className="mt-2 text-muted-foreground text-xs" data-testid="siem-retro">
      {[result, retro.truncated ? t("truncated") : "", retro.note ? `${retro.note}.` : ""].filter(Boolean).join(" ")}
    </p>
  );
}
