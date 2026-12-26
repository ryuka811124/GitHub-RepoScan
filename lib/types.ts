export type RepoInfo = {
  fullName: string;
  name: string;
  owner: string;
  url: string;
  description: string | null;
  createdAt: string;
  pushedAt: string | null;
  defaultBranch: string;
  /** null means GitHub could not supply the number. */
  commits: number | null;
  mergeCommits: number | null;
  mergedPullRequests: number | null;
  branches: number | null;
  /** People with a GitHub account. */
  contributors: number | null;
  /** Commit authors whose email is not linked to a GitHub account. */
  unlinkedContributors: number | null;
  language: string | null;
  license: string | null;
  stars: number;
  forks: number;
  archived: boolean;
  isFork: boolean;
};

export type Severity = "critical" | "high" | "medium" | "low";

export type Location = { path: string; line?: number; excerpt?: string };

export type Finding = {
  id: string;
  severity: Severity;
  title: string;
  explanation: string;
  locations: Location[];
  /** Total matches; can exceed locations.length. */
  count: number;
};

/** A single match, before matches of the same rule are grouped. */
export type Match = Omit<Finding, "locations" | "count"> & { location: Location };

export type Verdict = "malicious" | "suspicious" | "review" | "incomplete" | "clear" | "empty";

export type ScanResult = {
  fullName: string;
  verdict: Verdict;
  findings: Finding[];
  /** Reasons the check does not cover everything. Any entry rules out "clear". */
  gaps: string[];
  /** Context that does not affect the verdict. */
  notes: string[];
  filesScanned: number;
  filesTotal: number | null;
  dependenciesChecked: number;
  binariesFound: number;
  binariesChecked: number;
  antivirusEnabled: boolean;
  scannedAt: string;
  durationMs: number;
};
