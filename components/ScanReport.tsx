import type { Finding, ScanResult, Severity, Verdict } from "@/lib/types.ts";
import type { Load } from "./Analyzer.tsx";

const VERDICTS: Record<Verdict, { tone: string; title: string; text: string }> = {
  malicious: {
    tone: "danger",
    title: "Malware detected",
    text: "This repository matches known malware. Do not install, open or run it.",
  },
  suspicious: {
    tone: "danger",
    title: "Suspicious code found",
    text: "Some files behave the way malware does. Do not run this project until you have read the findings.",
  },
  review: {
    tone: "caution",
    title: "Some files need a closer look",
    text: "The items below are not proof of malware, but read them before you run this project.",
  },
  incomplete: {
    tone: "caution",
    title: "No malware found, but the check is incomplete",
    text: "Everything that could be read looks clean. Some parts could not be checked.",
  },
  clear: {
    tone: "good",
    title: "No malware found",
    text: "Every file was read and no malicious code was recognized. No scan can prove that code is completely safe.",
  },
  empty: { tone: "neutral", title: "This repository is empty", text: "There are no files to check yet." },
};

const SEVERITY: Record<Severity, string> = { critical: "Malware", high: "Suspicious", medium: "Review", low: "Note" };

const number = (n: number) => n.toLocaleString("en-US");

function FindingItem({ finding, repo }: { finding: Finding; repo: string }) {
  const { locations, count } = finding;
  return (
    <li className={`finding ${finding.severity}`}>
      <span className="severity">{SEVERITY[finding.severity]}</span>
      <div>
        <h3>{finding.title}</h3>
        <p>{finding.explanation}</p>
        <details open={count <= 3}>
          <summary>{count === 1 ? "1 place" : `${number(count)} places`}</summary>
          <ul>
            {locations.map(({ path, line, excerpt }, i) => (
              <li key={`${path}:${line}:${i}`}>
                {path.startsWith("Release ") ? (
                  <span className="path">{path}</span>
                ) : (
                  <a
                    className="path"
                    href={`https://github.com/${repo}/blob/HEAD/${path.split("/").map(encodeURIComponent).join("/")}${line ? `?plain=1#L${line}` : ""}`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    {path}
                    {line ? `:${line}` : ""}
                  </a>
                )}
                {excerpt && <code>{excerpt}</code>}
              </li>
            ))}
          </ul>
          {count > locations.length && <p>And {number(count - locations.length)} more.</p>}
        </details>
      </div>
    </li>
  );
}

const ICONS: Record<string, string> = {
  good: "m7 12.5 3.5 3.5L17 9",
  caution: "M12 7v6m0 3.5v.01",
  danger: "m8.5 8.5 7 7m0-7-7 7",
  neutral: "M8 12h8",
};

export function VerdictBanner({ scan }: { scan: Load<ScanResult> }) {
  const { tone, title, text } =
    scan.state === "done"
      ? VERDICTS[scan.data.verdict]
      : scan.state === "failed"
        ? { tone: "caution", title: "The malware check did not run", text: scan.message }
        : {
            tone: "neutral",
            title: "Checking files for malware…",
            text: "Small projects take a few seconds. Very large ones can take up to a minute.",
          };
  return (
    <section className={`verdict ${tone}`} role="status">
      {scan.state === "loading" ? (
        <span className="spinner" aria-hidden="true" />
      ) : (
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <circle cx="12" cy="12" r="11" />
          <path d={ICONS[tone]} />
        </svg>
      )}
      <div>
        <h2>{title}</h2>
        <p>{text}</p>
      </div>
    </section>
  );
}

export function ScanDetails({ result }: { result: ScanResult }) {
  if (result.verdict === "empty") return null;
  const partial = result.filesTotal !== null && result.filesTotal > result.filesScanned;

  return (
    <section>
      <h2>Malware check</h2>
      <dl className="tiles three">
        <div>
          <dt>Files read</dt>
          <dd>
            {number(result.filesScanned)}
            <small>{partial ? `Of ${number(result.filesTotal!)} on the default branch` : "On the default branch"}</small>
          </dd>
        </div>
        <div>
          <dt>Dependencies checked</dt>
          <dd>
            {number(result.dependenciesChecked)}
            <small>Against known malicious packages</small>
          </dd>
        </div>
        <div>
          <dt>Programs and archives</dt>
          <dd>
            {number(result.binariesFound)}
            <small>
              {result.binariesFound === 0 ? "None in the repository" : `${number(result.binariesChecked)} checked by antivirus engines`}
            </small>
          </dd>
        </div>
      </dl>

      {result.findings.length > 0 && (
        <>
          <h3 className="list-title">Findings</h3>
          <ul className="findings">
            {result.findings.map((finding) => (
              <FindingItem key={`${finding.id}:${finding.severity}`} finding={finding} repo={result.fullName} />
            ))}
          </ul>
        </>
      )}

      {(result.gaps.length > 0 || result.notes.length > 0) && (
        <div className="gaps">
          <h3>{result.gaps.length > 0 ? "Not checked" : "Also worth knowing"}</h3>
          <ul>
            {[...result.gaps, ...result.notes].map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
