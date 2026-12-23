// Pure helpers for showing how detected requests were answered and how far a
// source address got (securitysource/opensearch_outcome.go).

import type { SiemAttacker, SiemOutcomes } from "./siem-api";

export const OUTCOME_KEYS = ["ok", "rejected", "error", "blocked", "other"] as const;
export type OutcomeKey = (typeof OUTCOME_KEYS)[number];

// The response classes that occurred, in a fixed order.
export function outcomeParts(o: SiemOutcomes | undefined): { key: OutcomeKey; n: number }[] {
  if (!o) return [];
  return OUTCOME_KEYS.flatMap((key) => (o[key] ? [{ key, n: o[key] as number }] : []));
}

// An address whose every detection ARTEX's own diagnosis sent and that no
// anomaly names, as the server sorts it.
export function attackerArtexOnly(a: SiemAttacker) {
  return (a.artex ?? 0) > 0 && (a.artex ?? 0) >= a.detections && !a.anomalies?.length;
}

// The anomalies that are attack attempts by the address they name; the others
// are reconnaissance.
const ATTEMPTS = ["auth_failures", "password_spray"];

// Which stages an address reached, and by what: a detection's first time, or
// an anomaly (no time) for reconnaissance and guessed sign-ins.
export function attackerSteps(a: SiemAttacker) {
  const kinds = a.anomalies ?? [];
  return {
    recon: { reached: Boolean(a.recon) || kinds.some((k) => !ATTEMPTS.includes(k)), time: a.recon },
    attempt: { reached: Boolean(a.attempt) || kinds.some((k) => ATTEMPTS.includes(k)), time: a.attempt },
    success: { reached: Boolean(a.success), time: a.success },
  };
}
