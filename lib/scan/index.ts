import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import type { ReadableStream } from "node:stream/web";
import { ApiError, getRepo, gh } from "../github.ts";
import type { RepoRef } from "../parse.ts";
import type { Match, ScanResult } from "../types.ts";
import { type Contents, scanArchive, scanFile } from "./archive.ts";
import { findMaliciousDependencies, MAX_DEPENDENCIES, uniqueDependencies } from "./dependencies.ts";
import { decideVerdict, groupMatches } from "./report.ts";
import { antivirusEnabled, checkHashes, type Hashed } from "./virustotal.ts";

/** The hosting limit is 60 seconds. Reading stops early to leave time for the lookups. */
const READ_BUDGET_MS = 38_000;
const MAX_EXTRA_FILES = 200;
const MAX_EXTRA_BYTES = 5 * 1024 * 1024;

type Tree = { truncated: boolean; tree: { path: string; type: string; mode: string; size?: number }[] };
type Release = { tag_name: string; assets: { name: string; digest?: string | null }[] };

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
const encodePath = (path: string) => path.split("/").map(encodeURIComponent).join("/");

async function getTree(base: string): Promise<Tree | "empty" | null> {
  try {
    return (await (await gh(`${base}/git/trees/HEAD?recursive=1`)).json()) as Tree;
  } catch (error) {
    if (error instanceof ApiError && error.status === 409) return "empty";
    return null;
  }
}

async function getLatestRelease(base: string): Promise<Release | null> {
  try {
    const releases = (await (await gh(`${base}/releases?per_page=1`)).json()) as Release[];
    return releases[0] ?? null;
  } catch {
    return null;
  }
}

/** A repository can use .gitattributes to leave files out of its archive. Fetch those one by one. */
async function scanOmittedFiles(fullName: string, tree: Tree, contents: Contents, deadline: number) {
  const omitted = tree.tree.filter((item) => item.type === "blob" && !contents.seen.has(item.path));
  const queue = omitted.filter((item) => (item.size ?? 0) <= MAX_EXTRA_BYTES).slice(0, MAX_EXTRA_FILES);
  const total = omitted.length;
  let done = 0;
  await Promise.all(
    Array.from({ length: 10 }, async () => {
      for (let item = queue.shift(); item && Date.now() < deadline; item = queue.shift()) {
        try {
          const res = await fetch(`https://raw.githubusercontent.com/${fullName}/HEAD/${encodePath(item.path)}`, {
            signal: AbortSignal.timeout(8_000),
          });
          if (!res.ok) continue;
          const content = Buffer.from(await res.arrayBuffer());
          scanFile(contents, item.path, content, createHash("sha256").update(content).digest("hex"));
          done++;
        } catch {
          // Counted as unread below.
        }
      }
    }),
  );
  return total - done;
}

export async function scanRepo(ref: RepoRef): Promise<ScanResult> {
  const started = Date.now();
  const deadline = started + READ_BUDGET_MS;
  const { full_name: fullName } = await getRepo(ref);
  const base = `/repos/${fullName}`;

  const [tree, release] = await Promise.all([getTree(base), getLatestRelease(base)]);
  const result = (partial: Partial<ScanResult>): ScanResult => ({
    fullName,
    verdict: "empty",
    findings: [],
    gaps: [],
    notes: [],
    filesScanned: 0,
    filesTotal: 0,
    dependenciesChecked: 0,
    binariesFound: 0,
    binariesChecked: 0,
    antivirusEnabled: antivirusEnabled(),
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    ...partial,
  });
  if (tree === "empty") return result({});

  // No token is sent here, so only public content can ever be read.
  const download = await fetch(`https://codeload.github.com/${fullName}/tar.gz/HEAD`, {
    signal: AbortSignal.timeout(READ_BUDGET_MS + 5_000),
  }).catch(() => null);
  if (!download?.ok || !download.body) {
    throw new ApiError(502, "GitHub did not provide the repository's files. Try again in a moment.");
  }

  const gaps: string[] = [];
  const notes: string[] = [];
  let contents: Contents;
  try {
    contents = await scanArchive(Readable.fromWeb(download.body as ReadableStream), deadline);
  } catch (error) {
    console.error(error);
    throw new ApiError(502, "The download from GitHub was interrupted. Try again in a moment.");
  }

  const blobs = tree?.tree.filter((item) => item.type === "blob").length ?? null;
  const filesTotal = tree && !tree.truncated ? blobs : null;
  if (!contents.finished) {
    gaps.push("The repository is too large to read completely in the time available.");
  } else if (!tree) {
    gaps.push("GitHub's file list was unavailable, so hidden files could not be ruled out.");
  } else {
    const unread = await scanOmittedFiles(fullName, tree, contents, deadline);
    if (unread > 0) gaps.push(`${plural(unread, "file")} could not be read.`);
    if (tree.truncated) gaps.push("The repository has too many files for GitHub to list, so hidden files could not be ruled out.");
  }
  if (contents.truncatedFiles.length > 0) {
    gaps.push(`${plural(contents.truncatedFiles.length, "very large file")} only partly read.`);
  }
  if (contents.lfsPointers > 0) {
    gaps.push(`${plural(contents.lfsPointers, "file")} stored in Git LFS, outside the repository, not checked.`);
  }
  const submodules = tree?.tree.filter((item) => item.type === "commit").length ?? 0;
  if (submodules > 0) {
    gaps.push(`${plural(submodules, "linked repository", "linked repositories")} (submodules) not checked. Scan them separately.`);
  }

  const dependencies = uniqueDependencies(contents.dependencies);
  const checkable = dependencies.slice(0, MAX_DEPENDENCIES);
  if (dependencies.length > checkable.length) {
    gaps.push(`${plural(dependencies.length - checkable.length, "dependency", "dependencies")} over the limit not checked.`);
  }

  // Programs come first because antivirus lookups are limited.
  const binaries = [...contents.binaries].sort((a, b) => Number(b.kind === "program") - Number(a.kind === "program"));
  const assets: Hashed[] = (release?.assets ?? [])
    .filter((asset) => asset.digest?.startsWith("sha256:"))
    .map((asset) => ({ path: `Release ${release?.tag_name}: ${asset.name}`, sha256: asset.digest!.slice(7) }));

  let dependenciesChecked = checkable.length;
  const [dependencyMatches, antivirus] = await Promise.all([
    findMaliciousDependencies(checkable).catch((error): Match[] => {
      console.error(error);
      dependenciesChecked = 0;
      gaps.push("The malicious-package database did not respond, so dependencies were not checked.");
      return [];
    }),
    checkHashes([...binaries, ...assets]),
  ]);

  const binariesChecked = binaries.filter((file) => antivirus.checked.has(file.sha256)).length;
  const unchecked = binaries.length - binariesChecked;
  if (unchecked > 0) {
    gaps.push(`${plural(unchecked, "program or archive", "programs or archives")} in the repository not checked by antivirus.`);
  }
  if (release && release.assets.length > 0) {
    const checked = assets.filter((asset) => antivirus.checked.has(asset.sha256)).length;
    notes.push(
      `Release ${release.tag_name} offers ${plural(release.assets.length, "download")}. ${checked === 0 ? "None were" : `${checked} ${checked === 1 ? "was" : "were"}`} checked by antivirus.`,
    );
  }

  const findings = groupMatches([...contents.matches, ...dependencyMatches, ...antivirus.matches]);
  return result({
    verdict: decideVerdict(findings, gaps),
    findings,
    gaps,
    notes,
    filesScanned: contents.filesScanned,
    filesTotal,
    dependenciesChecked,
    binariesFound: binaries.length,
    binariesChecked,
  });
}
