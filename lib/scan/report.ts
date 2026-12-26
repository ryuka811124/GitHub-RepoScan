import type { Finding, Match, Severity, Verdict } from "../types.ts";

const ORDER: Severity[] = ["critical", "high", "medium", "low"];
const MAX_LOCATIONS = 20;

export function groupMatches(matches: Match[]): Finding[] {
  const groups = new Map<string, Finding>();
  for (const { location, ...rest } of matches) {
    const key = `${rest.id}:${rest.severity}`;
    const group = groups.get(key) ?? { ...rest, locations: [], count: 0 };
    group.count++;
    if (group.locations.length < MAX_LOCATIONS) group.locations.push(location);
    groups.set(key, group);
  }
  return [...groups.values()].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
}

/** "clear" is only given when nothing was found and nothing was left unchecked. */
export function decideVerdict(findings: Finding[], gaps: string[]): Verdict {
  const has = (severity: Severity) => findings.some((finding) => finding.severity === severity);
  if (has("critical")) return "malicious";
  if (has("high")) return "suspicious";
  if (has("medium")) return "review";
  return gaps.length > 0 ? "incomplete" : "clear";
}
