import type { Match } from "../types.ts";

export type Dependency = { ecosystem: string; name: string; version: string | null; path: string };

const MANIFEST =
  /(?:^|\/)(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|poetry\.lock|uv\.lock|Cargo\.lock|Gemfile\.lock)$/;

export const isManifest = (path: string) => MANIFEST.test(path);

type NpmLock = {
  packages?: Record<string, { name?: string; version?: string; link?: boolean }>;
  dependencies?: Record<string, NpmV1>;
};
type NpmV1 = { version?: string; dependencies?: Record<string, NpmV1> };

/** Folders whose manifests are not installed with the project itself. */
const SIDE_FOLDER = /(?:^|\/)(?:tests?|__tests__|fixtures?|__fixtures__|examples?|samples?|demos?|benchmarks?|docs?)\//i;

const EXACT = /^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/;

export function parseManifest(path: string, text: string): Dependency[] {
  const file = path.slice(path.lastIndexOf("/") + 1);
  const found: Dependency[] = [];
  const add = (ecosystem: string, name: string | undefined, version: string | null) => {
    if (name && name.length < 215) found.push({ ecosystem, name, version, path });
  };

  try {
    if (file === "package.json") {
      const json = JSON.parse(text) as Record<string, Record<string, unknown> | undefined>;
      for (const key of ["dependencies", "devDependencies", "optionalDependencies"]) {
        for (const [name, raw] of Object.entries(json[key] ?? {})) {
          const spec = String(raw);
          const alias = /^npm:(@?[^@]+)(?:@(.+))?$/.exec(spec);
          const range = alias ? (alias[2] ?? "*") : spec;
          if (/[:/]/.test(range)) continue; // git, file, workspace and URL references are not in the npm registry
          add("npm", alias ? alias[1] : name, EXACT.test(range) ? range : null);
        }
      }
    } else if (file === "package-lock.json" || file === "npm-shrinkwrap.json") {
      const lock = JSON.parse(text) as NpmLock;
      if (lock.packages) {
        for (const [key, entry] of Object.entries(lock.packages)) {
          const at = key.lastIndexOf("node_modules/");
          if (at !== -1 && !entry.link && entry.version) add("npm", entry.name ?? key.slice(at + 13), entry.version);
        }
      } else {
        const walk = (tree: Record<string, NpmV1> = {}) => {
          for (const [name, entry] of Object.entries(tree)) {
            if (entry.version && EXACT.test(entry.version)) add("npm", name, entry.version);
            walk(entry.dependencies);
          }
        };
        walk(lock.dependencies);
      }
    } else if (file === "yarn.lock") {
      for (const block of text.split(/\n(?=\S)/)) {
        const name = /^"?(@?[^@"\s]+)@/.exec(block);
        const alias = /^"?[^\n]*?@npm:(@?[^@"\s,]+)@/.exec(block);
        const version = /\n {2}version:? "?([^"\s]+)"?/.exec(block);
        if (name && version && !/@(?:workspace|file|link|portal):/.test(block.split("\n")[0])) {
          add("npm", (alias ?? name)[1], version[1]);
        }
      }
    } else if (file === "pnpm-lock.yaml") {
      for (const m of text.matchAll(/^ {2}['"]?\/?(@?[^@\s'"(]+)[@/](\d+\.\d+\.\d+[^\s'":(_]*)[^\n]*:/gm)) {
        add("npm", m[1], m[2]);
      }
    } else if (file.endsWith(".txt")) {
      for (const line of text.split("\n")) {
        const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:==\s*([^\s;,#*]+)\s*(?:[;#\\].*)?$|(?=[<>=~!;#\s]|$))/.exec(line);
        if (m) add("PyPI", m[1].toLowerCase().replace(/[-_.]+/g, "-"), m[2] ?? null);
      }
    } else if (file === "Gemfile.lock") {
      for (const m of text.matchAll(/^ {4}([A-Za-z0-9._-]+) \(([^)\s]+)\)$/gm)) add("RubyGems", m[1], m[2]);
    } else {
      const ecosystem = file === "Cargo.lock" ? "crates.io" : "PyPI";
      for (const m of text.matchAll(/\[\[package\]\]\r?\nname = "([^"]+)"\r?\nversion = "([^"]+)"/g)) add(ecosystem, m[1], m[2]);
    }
  } catch {
    // A manifest that does not parse cannot be installed from either.
  }
  return found;
}

/** Drops duplicates, and unpinned entries when a lock file supplies the exact version. */
export function uniqueDependencies(all: Dependency[]): Dependency[] {
  const pinned = new Set(all.filter((d) => d.version).map((d) => `${d.ecosystem}:${d.name}`));
  const unique = new Map<string, Dependency>();
  for (const d of all) {
    if (!d.version && pinned.has(`${d.ecosystem}:${d.name}`)) continue;
    const key = `${d.ecosystem}:${d.name}@${d.version ?? ""}`;
    const known = unique.get(key);
    if (!known || (SIDE_FOLDER.test(known.path) && !SIDE_FOLDER.test(d.path))) unique.set(key, d);
  }
  return [...unique.values()];
}

type Advisory = {
  withdrawn?: string;
  affected?: {
    package?: { name: string; ecosystem: string };
    ranges?: { events: Record<string, string>[] }[];
  }[];
};

const OSV = "https://api.osv.dev/v1";
export const MAX_DEPENDENCIES = 10_000;

async function osv<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(OSV + path, {
    method: body ? "POST" : "GET",
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error(`OSV returned ${res.status}`);
  return (await res.json()) as T;
}

/** True when every version of the package is malicious, not just a hijacked release. */
function coversAllVersions(advisory: Advisory, dep: Dependency): boolean {
  return (advisory.affected ?? []).some(
    (a) =>
      a.package?.name.toLowerCase() === dep.name.toLowerCase() &&
      a.ranges?.some((r) => r.events.some((e) => e.introduced === "0") && !r.events.some((e) => e.fixed || e.last_affected)),
  );
}

/** Looks dependencies up in the OpenSSF malicious-packages database, served by OSV. */
export async function findMaliciousDependencies(dependencies: Dependency[]): Promise<Match[]> {
  type Batch = { results: { vulns?: { id: string }[]; next_page_token?: string }[] };
  const batches: Dependency[][] = [];
  for (let i = 0; i < dependencies.length; i += 1000) batches.push(dependencies.slice(i, i + 1000));

  const suspects: { dep: Dependency; id: string }[] = [];
  const lookUp = async (deps: Dependency[], tokens?: string[]): Promise<void> => {
    const queries = deps.map((dep, i) => ({
      package: { name: dep.name, ecosystem: dep.ecosystem },
      ...(dep.version ? { version: dep.version } : {}),
      ...(tokens ? { page_token: tokens[i] } : {}),
    }));
    const { results } = await osv<Batch>("/querybatch", { queries });
    const more: [Dependency, string][] = [];
    results.forEach((result, i) => {
      for (const { id } of result.vulns ?? []) if (id.startsWith("MAL-")) suspects.push({ dep: deps[i], id });
      if (result.next_page_token) more.push([deps[i], result.next_page_token]);
    });
    if (more.length) await lookUp(more.map(([dep]) => dep), more.map(([, token]) => token));
  };
  await Promise.all(batches.map((batch) => lookUp(batch)));

  const matches = await Promise.all(
    suspects.slice(0, 50).map(async ({ dep, id }): Promise<Match | null> => {
      const advisory = await osv<Advisory>(`/vulns/${id}`);
      if (advisory.withdrawn) return null;
      if (!dep.version && !coversAllVersions(advisory, dep)) {
        return {
          id: "once-hijacked-dependency",
          severity: "low",
          title: "Depends on a package that once had a malicious release",
          explanation: "Only certain versions were affected. Pin a safe version in a lock file to be sure.",
          location: { path: dep.path, excerpt: `${dep.name} (${id})` },
        };
      }
      const excerpt = `${dep.name}${dep.version ? `@${dep.version}` : ""} (${id})`;
      if (SIDE_FOLDER.test(dep.path)) {
        return {
          id: "malicious-side-dependency",
          severity: "medium",
          title: "Known malicious package in a test or example folder",
          explanation: "The main project does not install it, but do not install dependencies inside the folders below.",
          location: { path: dep.path, excerpt },
        };
      }
      return {
        id: "malicious-dependency",
        severity: "critical",
        title: "Known malicious package",
        explanation: "This dependency is listed in the OpenSSF malicious-packages database. Do not install this project.",
        location: { path: dep.path, excerpt },
      };
    }),
  );
  return matches.filter((match) => match !== null);
}
