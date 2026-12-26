import type { Match } from "../types.ts";

export type Hashed = { path: string; sha256: string };

export const antivirusEnabled = () => Boolean(process.env.VIRUSTOTAL_API_KEY?.trim());

const maxLookups = () => {
  const n = Number(process.env.VIRUSTOTAL_MAX_LOOKUPS);
  return Number.isInteger(n) && n > 0 ? Math.min(n, 100) : 4;
};

/** Looks up file fingerprints on VirusTotal. The files themselves are never uploaded. */
export async function checkHashes(files: Hashed[]): Promise<{ matches: Match[]; checked: Set<string> }> {
  const matches: Match[] = [];
  const checked = new Set<string>();
  const key = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!key) return { matches, checked };

  const queue = [...new Map(files.map((file) => [file.sha256, file])).values()].slice(0, maxLookups());
  await Promise.all(
    queue.map(async ({ path, sha256 }) => {
      try {
        const res = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
          headers: { "x-apikey": key },
          signal: AbortSignal.timeout(8_000),
        });
        if (!res.ok) return; // 404: never seen by VirusTotal, so still unchecked
        const body = (await res.json()) as {
          data: { attributes: { last_analysis_stats: Record<string, number> } };
        };
        const stats = body.data.attributes.last_analysis_stats;
        checked.add(sha256);
        const detections = stats.malicious ?? 0;
        if (detections === 0) return;
        const certain = detections >= 3;
        matches.push({
          id: certain ? "antivirus-detection" : "antivirus-possible",
          severity: certain ? "critical" : "medium",
          title: certain ? "Detected as malware by antivirus engines" : "Flagged by one or two antivirus engines",
          explanation: certain
            ? "Several antivirus engines on VirusTotal identify this file as malicious."
            : "So few detections are often a false alarm, but the file deserves a closer look.",
          location: { path, excerpt: `${detections} engines, SHA-256 ${sha256}` },
        });
      } catch {
        // Timeouts leave the file unchecked, which the report states.
      }
    }),
  );
  return { matches, checked };
}
