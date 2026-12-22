import type { SiemCoverageStatus, SiemCoverageTechnique } from "./siem-api.ts";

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

// The technique's page on attack.mitre.org; a sub-technique has its own.
export function techniqueURL(id: string): string | undefined {
  const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(id);
  if (!m) return undefined;
  return `https://attack.mitre.org/techniques/T${m[1]}/${m[2] ? `${m[2]}/` : ""}`;
}
