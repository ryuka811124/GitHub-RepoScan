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

export function ScanReport({ scan }: { scan: Load<ScanResult> }) {
  if (scan.state !== "done") {
    const failed = scan.state === "failed";
    return (
      <section>
        <div className={`verdict ${failed ? "caution" : "neutral working"}`} role="status">
          <h2>{failed ? "The malware check did not run" : "Checking files for malware…"}</h2>
          <p>{failed ? scan.message : "Small projects take a few seconds. Very large ones can take up to a minute."}</p>
        </div>
      </section>
    );
  }

  const result = scan.data;
  const verdict = VERDICTS[result.verdict];
  const files =
    result.filesTotal !== null && result.filesTotal > result.filesScanned
      ? `${number(result.filesScanned)} of ${number(result.filesTotal)}`
      : number(result.filesScanned);

  return (
    <section>
      <div className={`verdict ${verdict.tone}`} role="status">
        <h2>{verdict.title}</h2>
        <p>{verdict.text}</p>
      </div>

      {result.findings.length > 0 && (
        <ul className="findings">
          {result.findings.map((finding) => (
            <FindingItem key={`${finding.id}:${finding.severity}`} finding={finding} repo={result.fullName} />
          ))}
        </ul>
      )}

      {result.verdict !== "empty" && (
        <div className="coverage">
          <h3>What was checked</h3>
          <ul>
            <li>{files} files on the default branch, read for malicious code patterns</li>
            <li>{number(result.dependenciesChecked)} dependencies, compared with a list of known malicious packages</li>
            <li>
              {result.binariesFound === 0
                ? "No compiled programs or archives in the repository"
                : `${number(result.binariesChecked)} of ${number(result.binariesFound)} programs and archives, looked up with antivirus engines`}
            </li>
          </ul>
          {result.gaps.length > 0 && (
            <>
              <h3>What was not checked</h3>
              <ul>
                {result.gaps.map((gap) => (
                  <li key={gap}>{gap}</li>
                ))}
              </ul>
            </>
          )}
          {result.notes.map((note) => (
            <p key={note}>{note}</p>
          ))}
        </div>
      )}
    </section>
  );
}
