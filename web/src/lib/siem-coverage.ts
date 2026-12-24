import type { SiemCoverage, SiemCoverageStatus, SiemCoverageTechnique } from "./siem-api.ts";

// MITRE ATT&CK enterprise tactics in matrix order, as Sigma tags them.
export const SIEM_TACTICS = [
  "reconnaissance",
  "resource_development",
  "initial_access",
  "execution",
  "persistence",
  "privilege_escalation",
  "defense_evasion",
  "credential_access",
  "discovery",
  "lateral_movement",
  "collection",
  "command_and_control",
  "exfiltration",
  "impact",
];

export interface CoverageColumn {
  tactic: string; // "" for techniques whose rules name no tactic
  techniques: SiemCoverageTechnique[];
}

// The techniques by tactic in matrix order, as the ATT&CK matrix lays them
// out: a technique under every tactic its rules name, so each column shows
// all that covers it. Techniques with no tactic come last.
export function coverageColumns(techniques: SiemCoverageTechnique[]): CoverageColumn[] {
  const by = new Map<string, SiemCoverageTechnique[]>();
  for (const technique of techniques) {
    const tactics = technique.tactics.filter((tactic) => SIEM_TACTICS.includes(tactic));
    for (const tactic of tactics.length ? tactics : [""]) {
      by.set(tactic, [...(by.get(tactic) ?? []), technique]);
    }
  }
  const order = (tactic: string) => (tactic ? SIEM_TACTICS.indexOf(tactic) : SIEM_TACTICS.length);
  return [...by.entries()]
    .sort(([a], [b]) => order(a) - order(b))
    .map(([tactic, list]) => ({ tactic, techniques: [...list].sort((a, b) => a.id.localeCompare(b.id)) }));
}

// How many techniques are at each status.
export function coverageCounts(techniques: SiemCoverageTechnique[]): Record<SiemCoverageStatus, number> {
  const counts: Record<SiemCoverageStatus, number> = { validated: 0, detected: 0, rule: 0 };
  for (const technique of techniques) {
    if (technique.status in counts) counts[technique.status]++;
  }
  return counts;
}

const NAVIGATOR_COLORS: Record<SiemCoverageStatus, string> = {
  rule: "#d4d4d8",
  detected: "#7dd3fc",
  validated: "#34d399",
};
const NAVIGATOR_SCORES: Record<SiemCoverageStatus, number> = { rule: 1, detected: 2, validated: 3 };

// The coverage as a layer that ATT&CK Navigator opens, in version 4.5 of its format
// (mitre-attack/attack-navigator, layers/spec/v4.5).
export function navigatorLayer(
  coverage: Pick<SiemCoverage, "techniques">,
  names: {
    title: string;
    description: string;
    status: (status: SiemCoverageStatus) => string;
    rule: (name: string) => string;
    ruleLabel: string;
  },
) {
  const statuses = ["rule", "detected", "validated"] as const;
  return {
    name: names.title,
    versions: { navigator: "4.9.1", layer: "4.5" },
    domain: "enterprise-attack",
    description: names.description,
    layout: { layout: "side", showName: true, showID: true, expandedSubtechniques: "annotated" },
    techniques: coverage.techniques
      .filter((technique) => techniqueURL(technique.id))
      .flatMap((technique) => {
        const tactics = technique.tactics.filter((tactic) => SIEM_TACTICS.includes(tactic));
        const cell = {
          techniqueID: technique.id,
          score: NAVIGATOR_SCORES[technique.status],
          color: NAVIGATOR_COLORS[technique.status],
          comment: names.status(technique.status),
          enabled: true,
          metadata: technique.rules.map((rule) => ({ name: names.ruleLabel, value: names.rule(rule.name) })),
        };
        // Without a tactic Navigator marks the technique wherever it stands.
        return tactics.length ? tactics.map((tactic) => ({ ...cell, tactic: tactic.replaceAll("_", "-") })) : [cell];
      }),
    gradient: { colors: statuses.map((status) => NAVIGATOR_COLORS[status]), minValue: 1, maxValue: 3 },
    legendItems: statuses.map((status) => ({ label: names.status(status), color: NAVIGATOR_COLORS[status] })),
  };
}

// The technique's page on attack.mitre.org; a sub-technique has its own.
export function techniqueURL(id: string): string | undefined {
  const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(id);
  if (!m) return undefined;
  return `https://attack.mitre.org/techniques/T${m[1]}/${m[2] ? `${m[2]}/` : ""}`;
}
