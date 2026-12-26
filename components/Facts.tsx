import type { ReactNode } from "react";
import type { RepoInfo } from "@/lib/types.ts";
import type { Load } from "./Analyzer.tsx";

const number = (n: number) => n.toLocaleString("en-US");
const plural = (n: number, one: string) => `${number(n)} ${n === 1 ? one : `${one}s`}`;

function ago(iso: string): string {
  const days = Math.floor((Date.now() - Date.parse(iso)) / 86_400_000);
  const format = new Intl.RelativeTimeFormat("en", { numeric: "always" });
  if (days < 1) return "Within the last 24 hours";
  if (days < 60) return format.format(-days, "day");
  if (days < 730) return format.format(-Math.round(days / 30.44), "month");
  return format.format(-Math.floor(days / 365.25), "year");
}

function When({ iso }: { iso: string }) {
  const date = new Date(iso);
  return (
    <time dateTime={iso} title={date.toLocaleString("en-US", { dateStyle: "full", timeStyle: "long" })}>
      {date.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" })}
    </time>
  );
}

const ICONS = {
  Commits: "M2 12h6m8 0h6M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z",
  Merges: "M9 6a3 3 0 1 1-6 0 3 3 0 0 1 6 0Zm0 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Zm12-4a3 3 0 1 1-6 0 3 3 0 0 1 6 0ZM6 9v6m0-6c0 3 4 5 9 5",
  Branches: "M9 5a3 3 0 1 1-6 0 3 3 0 0 1 6 0Zm0 14a3 3 0 1 1-6 0 3 3 0 0 1 6 0ZM21 7a3 3 0 1 1-6 0 3 3 0 0 1 6 0ZM6 8v8m12-6c0 4-12 1-12 6",
  Contributors: "M13 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0ZM2 20c0-4 3-6 7-6s7 2 7 6M16 4.5a4 4 0 0 1 0 7M18.5 14.5c2.2.8 3.5 2.7 3.5 5.5",
};

const Placeholder = () => <span className="placeholder" role="img" aria-label="Loading" />;

function Tile({ label, value, note }: { label: keyof typeof ICONS; value?: number | null; note?: string }) {
  return (
    <div>
      <dt>
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path d={ICONS[label]} />
        </svg>
        {label}
      </dt>
      <dd className={value === null ? "missing" : undefined}>
        {value === undefined ? <Placeholder /> : value === null ? "Not available" : number(value)}
        {note && <small>{note}</small>}
      </dd>
    </div>
  );
}

function Fact({ label, value, note }: { label: string; value?: ReactNode; note?: string }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        {value ?? <Placeholder />}
        {note && <small>{note}</small>}
      </dd>
    </div>
  );
}

export function RepoTitle({ target, info }: { target: string; info: Load<RepoInfo> }) {
  const repo = info.state === "done" ? info.data : null;
  const extras = repo
    ? [
        repo.language,
        repo.license ? `${repo.license} license` : "No license",
        plural(repo.stars, "star"),
        plural(repo.forks, "fork"),
        repo.isFork && "Forked from another repository",
        repo.archived && "Archived",
      ].filter(Boolean)
    : [];
  return (
    <section className="title">
      <div>
        <h2>{repo?.fullName ?? target}</h2>
        {repo?.description && <p>{repo.description}</p>}
        {extras.length > 0 && (
          <ul>
            {extras.map((text) => (
              <li key={String(text)}>{text}</li>
            ))}
          </ul>
        )}
      </div>
      {repo && (
        <a href={repo.url} target="_blank" rel="noreferrer">
          Open on GitHub
        </a>
      )}
    </section>
  );
}

export function Facts({ info }: { info: Load<RepoInfo> }) {
  if (info.state === "failed") {
    return (
      <section>
        <h2>Repository</h2>
        <p className="failure" role="alert">
          {info.message}
        </p>
      </section>
    );
  }
  const repo = info.state === "done" ? info.data : null;
  return (
    <section>
      <h2>Repository</h2>
      <dl className="tiles four">
        <Tile label="Commits" value={repo?.commits} note={repo ? "On the default branch" : undefined} />
        <Tile
          label="Merges"
          value={repo?.mergeCommits}
          note={
            repo
              ? repo.mergedPullRequests === null
                ? "Merge commits"
                : `Merge commits. ${plural(repo.mergedPullRequests, "pull request")} merged.`
              : undefined
          }
        />
        <Tile label="Branches" value={repo?.branches} />
        <Tile
          label="Contributors"
          value={repo?.contributors}
          note={
            repo
              ? repo.unlinkedContributors
                ? `Plus ${plural(repo.unlinkedContributors, "email")} without an account`
                : "With a GitHub account"
              : undefined
          }
        />
      </dl>
      <dl className="facts">
        <Fact label="Project name" value={repo?.name} note={repo ? `Owned by ${repo.owner}` : undefined} />
        <Fact label="Created" value={repo && <When iso={repo.createdAt} />} note={repo ? ago(repo.createdAt) : undefined} />
        <Fact
          label="Last push"
          value={repo && (repo.pushedAt ? <When iso={repo.pushedAt} /> : "Never")}
          note={repo?.pushedAt ? ago(repo.pushedAt) : undefined}
        />
        <Fact label="Default branch" value={repo?.defaultBranch} />
      </dl>
    </section>
  );
}
