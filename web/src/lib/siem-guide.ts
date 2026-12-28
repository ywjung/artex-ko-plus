// What to do about a detection rule's matches; an anomaly's guide goes by its
// kind, under siem.guide.anomalies. The practice rules
// (lab/practice-opensearch/siem-rules) have a guide in the app's words, under
// siem.guide.rules in the messages; of any other rule the app shows what its
// author wrote (securitysource/opensearch_rules.go, RuleAbout).

// Types only, so the node tests can load this file on its own.
import type { SiemIncident, SiemRuleAbout } from "@/lib/siem-api";

// The practice rules by title: the rule file's name is the guide's key.
export const RULE_GUIDES = {
  "ARTEX practice - Administrative API access": "admin_api_access",
  "ARTEX practice - Continue code used outside a browser": "continue_code",
  "ARTEX practice - FTP directory access": "ftp_directory_access",
  "ARTEX practice - Java code injection attempt (SigmaHQ/frack113·Harjot Singh·cyb3rjy0t)": "java_code_injection",
  "ARTEX practice - JNDI injection attempt (SigmaHQ/Florian Roth)": "jndi_injection",
  "ARTEX practice - Login failure": "login_failure",
  "ARTEX practice - Path traversal attempt": "path_traversal",
  "ARTEX practice - Scanner user agent": "scanner_user_agent",
  "ARTEX practice - Backup or confidential file probe": "sensitive_file_probe",
  "ARTEX practice - Application settings read outside a browser": "settings_read",
  "ARTEX practice - Source code folder probe (SigmaHQ/James Ahearn)": "source_code_probe",
  "ARTEX practice - SQL injection attempt": "sql_injection",
  "ARTEX practice - Template injection attempt (SigmaHQ/Nasreddine Bencherchali)": "template_injection",
  "ARTEX practice - Two-factor secret read outside a browser": "two_factor_secret",
  "ARTEX practice - Cross-site scripting attempt": "xss_attempt",
} as const;

export type RuleGuideKey = (typeof RULE_GUIDES)[keyof typeof RULE_GUIDES];

export const GUIDE_PARTS = ["check", "block", "benign"] as const;

export type RuleGuide = { rule: string; key?: RuleGuideKey; about?: SiemRuleAbout };

const STAGES = ["recon", "attempt", "success"];
const LEVELS = ["informational", "low", "medium", "high", "critical"];

// The incident's rules that something can be said about, the one to look at
// first at the front: the furthest stage, then the level, then the earliest.
export function incidentGuides(
  incident: Pick<SiemIncident, "rules">,
  about: Readonly<Record<string, SiemRuleAbout>> = {},
): RuleGuide[] {
  return incident.rules
    .toSorted(
      (a, b) =>
        STAGES.indexOf(b.stage) - STAGES.indexOf(a.stage) ||
        LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) ||
        Date.parse(a.first) - Date.parse(b.first),
    )
    .flatMap(({ rule }): RuleGuide[] => {
      const key = Object.hasOwn(RULE_GUIDES, rule) ? RULE_GUIDES[rule as keyof typeof RULE_GUIDES] : undefined;
      if (key) return [{ rule, key }];
      return Object.hasOwn(about, rule) ? [{ rule, about: about[rule] }] : [];
    });
}
