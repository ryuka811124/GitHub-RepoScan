export type RepoRef = { owner: string; repo: string };

const OWNER = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const REPO = /^[A-Za-z0-9._-]{1,100}$/;

/** Accepts a GitHub URL, an SSH address or "owner/name". Returns null for anything else. */
export function parseRepo(input: string): RepoRef | null {
  let rest = input.trim();
  if (rest.length > 500) return null;

  const ssh = /^(?:ssh:\/\/)?git@github\.com[:/](.+)$/i.exec(rest);
  if (ssh) {
    rest = ssh[1];
  } else if (/^(?:https?:\/\/|git:\/\/)?(?:www\.)?github\.com\//i.test(rest)) {
    rest = rest.replace(/^(?:https?:\/\/|git:\/\/)?(?:www\.)?github\.com\//i, "");
  } else if (rest.includes("://") || rest.split("/").length !== 2) {
    return null;
  }

  const [owner = "", rawRepo = ""] = rest.split(/[?#]/)[0].split("/");
  const repo = rawRepo.replace(/\.git$/i, "");
  if (!OWNER.test(owner) || !REPO.test(repo) || repo === "." || repo === "..") return null;
  return { owner, repo };
}
