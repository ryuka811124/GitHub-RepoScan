import type { RepoInfo } from "@/lib/types.ts";
import type { Load } from "./Analyzer.tsx";

const number = (n: number | null) => (n === null ? "Not available" : n.toLocaleString("en-US"));

function When({ iso }: { iso: string | null }) {
  if (!iso) return "Never";
  const date = new Date(iso);
  return (
    <time dateTime={iso} title={date.toLocaleString("en-US", { dateStyle: "full", timeStyle: "long" })}>
      {date.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" })}
    </time>
  );
}

function ago(iso: string): string {
  const days = Math.floor((Date.now() - Date.parse(iso)) / 86_400_000);
  const format = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  if (days < 1) return "within the last 24 hours";
  if (days < 60) return format.format(-days, "day");
  if (days < 730) return format.format(-Math.round(days / 30.44), "month");
  return format.format(-Math.floor(days / 365.25), "year");
}

const LABELS = ["Project name", "Created", "Last push", "Default branch", "Commits", "Merges", "Branches", "Contributors"];

export function Facts({ target, info }: { target: string; info: Load<RepoInfo> }) {
  if (info.state === "failed") {
    return (
      <section>
        <h2>Repository details</h2>
        <p className="failure" role="alert">
          {info.message}
        </p>
      </section>
    );
  }

  const repo = info.state === "done" ? info.data : null;
  const rows: [string, React.ReactNode, string | null][] = repo
    ? [
        ["Project name", repo.name, `Owned by ${repo.owner}`],
        ["Created", <When key="c" iso={repo.createdAt} />, ago(repo.createdAt)],
        ["Last push", <When key="p" iso={repo.pushedAt} />, repo.pushedAt && ago(repo.pushedAt)],
        ["Default branch", repo.defaultBranch, null],
        ["Commits", number(repo.commits), "On the default branch"],
        [
          "Merges",
          number(repo.mergeCommits),
          repo.mergedPullRequests === null
            ? "Merge commits"
            : `Merge commits, plus ${number(repo.mergedPullRequests)} pull requests merged`,
        ],
        ["Branches", number(repo.branches), null],
        [
          "Contributors",
          number(repo.contributors),
          repo.unlinkedContributors ? `And ${number(repo.unlinkedContributors)} emails with no GitHub account` : "With a GitHub account",
        ],
      ]
    : LABELS.map((label) => [label, null, null]);

  const extras = repo && [
    repo.language,
    repo.license ? `${repo.license} license` : "No license",
    `${number(repo.stars)} ${repo.stars === 1 ? "star" : "stars"}`,
    `${number(repo.forks)} ${repo.forks === 1 ? "fork" : "forks"}`,
    repo.isFork && "This is a fork",
    repo.archived && "Archived",
  ];

  return (
    <section>
      <h2>
        {repo ? (
          <a href={repo.url} target="_blank" rel="noreferrer">
            {repo.fullName}
          </a>
        ) : (
          target
        )}
      </h2>
      {repo?.description && <p className="description">{repo.description}</p>}
      <dl className="facts">
        {rows.map(([label, value, note]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>
              {value === null ? <span className="placeholder" aria-label="Loading" /> : <strong>{value}</strong>}
              {note && <small>{note}</small>}
            </dd>
          </div>
        ))}
      </dl>
      {extras && (
        <ul className="extras">
          {extras.filter(Boolean).map((text) => (
            <li key={String(text)}>{text}</li>
          ))}
        </ul>
      )}
    </section>
  );
}
