import type { RepoRef } from "./parse.ts";
import type { RepoInfo } from "./types.ts";

const API = "https://api.github.com";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function gh(path: string): Promise<Response> {
  const token = process.env.GITHUB_TOKEN?.trim();
  let res: Response;
  try {
    res = await fetch(API + path, {
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "github-repo-scan",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    throw new ApiError(502, "GitHub did not respond. Try again in a moment.");
  }
  if (res.ok) return res;

  if (res.status === 401) {
    throw new ApiError(500, "GitHub rejected this site's access token. The site owner needs to replace GITHUB_TOKEN.");
  }
  const limited =
    res.status === 429 ||
    (res.status === 403 && (res.headers.get("x-ratelimit-remaining") === "0" || res.headers.has("retry-after")));
  if (limited) {
    const reset = Number(res.headers.get("x-ratelimit-reset")) * 1000;
    const wait = Number(res.headers.get("retry-after")) * 1000 || reset - Date.now();
    const minutes = Math.max(1, Math.ceil((Number.isFinite(wait) ? wait : 60_000) / 60_000));
    throw new ApiError(429, `GitHub's request limit has been reached. Try again in about ${minutes} min.`);
  }
  if (res.status === 404 || res.status === 451) {
    throw new ApiError(404, "No public repository found at that address. Check the spelling, or whether it is private.");
  }
  throw new ApiError(res.status, `GitHub returned an error (${res.status}).`);
}

type RawRepo = {
  full_name: string;
  name: string;
  owner: { login: string };
  html_url: string;
  description: string | null;
  created_at: string;
  pushed_at: string | null;
  default_branch: string;
  language: string | null;
  license: { spdx_id: string | null; name: string } | null;
  stargazers_count: number;
  forks_count: number;
  archived: boolean;
  fork: boolean;
  private: boolean;
};

export async function getRepo({ owner, repo }: RepoRef): Promise<RawRepo> {
  const raw = (await (await gh(`/repos/${owner}/${repo}`)).json()) as RawRepo;
  // The site's token may be able to read private repositories. Visitors must not.
  if (raw.private) {
    throw new ApiError(404, "No public repository found at that address. Check the spelling, or whether it is private.");
  }
  return raw;
}

/** With one item per page, the number of the last page is the number of items. */
export function countFromLink(link: string | null, itemsOnPage: number): number {
  const last = link?.split(",").find((part) => part.includes('rel="last"'));
  const page = last && /[?&]page=(\d+)/.exec(last);
  return page ? Number(page[1]) : itemsOnPage;
}

async function count(path: string): Promise<number> {
  const res = await gh(path);
  if (res.status === 204) return 0;
  const items = (await res.json()) as unknown[];
  return countFromLink(res.headers.get("link"), items.length);
}

async function countCommits(base: string): Promise<number> {
  try {
    return await count(`${base}/commits?per_page=1`);
  } catch (error) {
    if (error instanceof ApiError && error.status === 409) return 0; // empty repository
    throw error;
  }
}

async function searchCount(kind: "commits" | "issues", query: string): Promise<number | null> {
  const res = await gh(`/search/${kind}?per_page=1&q=${encodeURIComponent(query)}`);
  const body = (await res.json()) as { total_count: number; incomplete_results: boolean };
  return body.incomplete_results ? null : body.total_count;
}

async function countMergeCommits(base: string, raw: RawRepo, commits: number): Promise<number | null> {
  // Short histories are read directly. Forks are too, because GitHub does not index their commits for search.
  const pages = Math.ceil(commits / 100);
  const maxPages = !raw.fork ? 1 : process.env.GITHUB_TOKEN ? 50 : 5;
  if (pages <= maxPages) {
    let merges = 0;
    for (let start = 1; start <= pages; start += 10) {
      const batch = Array.from({ length: Math.min(10, pages - start + 1) }, (_, i) => start + i);
      const results = await Promise.all(
        batch.map(async (page) => {
          const res = await gh(`${base}/commits?per_page=100&page=${page}`);
          return (await res.json()) as { parents: unknown[] }[];
        }),
      );
      merges += results.flat().filter((commit) => commit.parents.length > 1).length;
    }
    return merges;
  }
  return raw.fork ? null : searchCount("commits", `repo:${raw.full_name} merge:true`);
}

export async function getRepoInfo(ref: RepoRef): Promise<RepoInfo> {
  const raw = await getRepo(ref);
  const base = `/repos/${raw.full_name}`;
  // One missing number should not hide the rest.
  const optional = (promise: Promise<number | null>) => promise.catch(() => null);

  const commitsPromise = optional(countCommits(base));
  const [commits, mergeCommits, mergedPullRequests, branches, contributors, allContributors] = await Promise.all([
    commitsPromise,
    optional(commitsPromise.then((n) => (n === null ? null : countMergeCommits(base, raw, n)))),
    optional(searchCount("issues", `repo:${raw.full_name} is:pr is:merged`)),
    optional(count(`${base}/branches?per_page=1`)),
    optional(count(`${base}/contributors?per_page=1`)),
    optional(count(`${base}/contributors?per_page=1&anon=1`)),
  ]);

  return {
    fullName: raw.full_name,
    name: raw.name,
    owner: raw.owner.login,
    url: raw.html_url,
    description: raw.description,
    createdAt: raw.created_at,
    pushedAt: raw.pushed_at,
    defaultBranch: raw.default_branch,
    commits,
    mergeCommits,
    mergedPullRequests,
    branches,
    contributors,
    unlinkedContributors:
      contributors === null || allContributors === null ? null : Math.max(0, allContributors - contributors),
    language: raw.language,
    license: raw.license ? (raw.license.spdx_id === "NOASSERTION" ? "Custom" : raw.license.spdx_id) : null,
    stars: raw.stargazers_count,
    forks: raw.forks_count,
    archived: raw.archived,
    isFork: raw.fork,
  };
}
