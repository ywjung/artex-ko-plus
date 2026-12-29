// The published name of the attack a SIEM rule is about, with one public page
// that uses it. A hunt only reads pages that mention its research term word
// for word, and neither the question nor a rule's title appears in them. With
// web search off, the page is also the only thing there is to read.
//
// Every pair here was run through the research step (hunting/research.go).

export interface HuntTopic {
  name: string;
  url: string;
  rule: RegExp; // a rule title about this attack
}

// In order: a title matching several takes the first ("Java code injection
// via JNDI"), and an attempt comes before the probing that led to it.
export const HUNT_TOPICS: readonly HuntTopic[] = [
  { name: "SQL injection", url: "https://cwe.mitre.org/data/definitions/89.html", rule: /\bsql ?injection|\bsqli\b/i },
  { name: "JNDI", url: "https://logging.apache.org/security.html", rule: /\bjndi|log4j|log4shell/i },
  {
    name: "template injection",
    url: "https://cwe.mitre.org/data/definitions/1336.html",
    rule: /template injection|\bssti\b/i,
  },
  { name: "command injection", url: "https://cwe.mitre.org/data/definitions/77.html", rule: /command injection/i },
  { name: "code injection", url: "https://cwe.mitre.org/data/definitions/94.html", rule: /code injection/i },
  {
    name: "cross-site scripting",
    url: "https://cwe.mitre.org/data/definitions/79.html",
    rule: /cross[- ]site scripting|\bxss\b/i,
  },
  {
    name: "server-side request forgery",
    url: "https://cwe.mitre.org/data/definitions/918.html",
    rule: /server[- ]side request forgery|\bssrf\b/i,
  },
  {
    name: "path traversal",
    url: "https://cwe.mitre.org/data/definitions/22.html",
    rule: /(path|directory) traversal/i,
  },
  {
    name: "brute force",
    url: "https://cwe.mitre.org/data/definitions/307.html",
    rule: /brute[- ]?force|(login|logon|sign-?in) fail/i,
  },
  {
    name: "forced browsing",
    url: "https://cwe.mitre.org/data/definitions/425.html",
    rule: /forced browsing|(file|folder|directory) (probe|access)/i,
  },
];

const CVE = /\bCVE-\d{4}-\d{4,}\b/i;

// huntTopic names what to look up for the rules that matched, or "" when none
// of them is about an attack with a published name: that is left to the user.
export function huntTopic(rules: readonly string[]): string {
  for (const rule of rules) {
    const cve = CVE.exec(rule);
    if (cve) return cve[0].toUpperCase();
  }
  return HUNT_TOPICS.find((topic) => rules.some((rule) => topic.rule.test(rule)))?.name ?? "";
}

export function huntTopicURL(name: string): string {
  const wanted = name.trim().toLowerCase();
  return HUNT_TOPICS.find((topic) => topic.name.toLowerCase() === wanted)?.url ?? "";
}
