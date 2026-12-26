import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { createGunzip } from "node:zlib";
import { extract } from "tar-stream";
import type { Match } from "../types.ts";
import { type BinaryKind, identify, isEicar, scanBinary } from "./binary.ts";
import { type Dependency, isManifest, parseManifest } from "./dependencies.ts";
import { scanText } from "./rules.ts";

/** Text beyond this point in a single file is not read. */
const MAX_TEXT = 8 * 1024 * 1024;
/** Lock files can be larger and must be whole to parse. */
const MAX_MANIFEST = 40 * 1024 * 1024;
const MAX_UNPACKED = 3 * 1024 * 1024 * 1024;

export type Contents = {
  matches: Match[];
  dependencies: Dependency[];
  binaries: { path: string; sha256: string; kind: BinaryKind }[];
  /** Every path seen, including links. */
  seen: Set<string>;
  filesScanned: number;
  truncatedFiles: string[];
  lfsPointers: number;
  /** False when time or size ran out first. */
  finished: boolean;
};

export const emptyContents = (): Contents => ({
  matches: [],
  dependencies: [],
  binaries: [],
  seen: new Set(),
  filesScanned: 0,
  truncatedFiles: [],
  lfsPointers: 0,
  finished: true,
});

function decode(content: Buffer): string | null {
  if (content[0] === 0xff && content[1] === 0xfe) return content.toString("utf16le", 2);
  return content.subarray(0, 8192).includes(0) ? null : content.toString("utf8");
}

export function scanFile(out: Contents, path: string, content: Buffer, sha256: string, truncated = false) {
  out.seen.add(path);
  out.filesScanned++;

  if (isEicar(content)) {
    out.matches.push({
      id: "eicar",
      severity: "critical",
      title: "Antivirus test file (EICAR)",
      explanation: "A harmless file that every antivirus tool is meant to detect. It is not a real virus.",
      location: { path },
    });
    return;
  }

  const kind = identify(path, content.subarray(0, 4096));
  out.matches.push(...scanBinary(path, content, kind));
  if (kind) {
    out.binaries.push({ path, sha256, kind });
    return;
  }

  const text = decode(content);
  if (text === null) return;
  if (truncated) out.truncatedFiles.push(path);
  if (text.startsWith("version https://git-lfs.github.com/spec/")) {
    out.lfsPointers++;
    return;
  }
  out.matches.push(...scanText(path, text));
  if (isManifest(path)) out.dependencies.push(...parseManifest(path, text));
}

/** Reads a GitHub .tar.gz as it downloads. Nothing is written to disk and nothing is executed. */
export async function scanArchive(source: Readable, deadline: number, out = emptyContents()): Promise<Contents> {
  const gunzip = createGunzip();
  const tar = extract();
  source.on("error", (error) => gunzip.destroy(error));
  gunzip.on("error", (error) => tar.destroy(error));
  source.pipe(gunzip).pipe(tar);

  let unpacked = 0;
  try {
    for await (const entry of tar) {
      const path = entry.header.name.slice(entry.header.name.indexOf("/") + 1);
      if (entry.header.type !== "file") {
        if (entry.header.type !== "directory") out.seen.add(path);
        entry.resume();
        continue;
      }
      const limit = isManifest(path) ? MAX_MANIFEST : MAX_TEXT;
      const hash = createHash("sha256");
      const chunks: Buffer[] = [];
      let kept = 0;
      let size = 0;
      for await (const chunk of entry as AsyncIterable<Buffer>) {
        hash.update(chunk);
        size += chunk.length;
        unpacked += chunk.length;
        if (kept < limit) {
          chunks.push(chunk);
          kept += chunk.length;
        }
        if (unpacked > MAX_UNPACKED || Date.now() > deadline) {
          out.finished = false;
          return out;
        }
      }
      scanFile(out, path, Buffer.concat(chunks), hash.digest("hex"), size > kept);
    }
  } finally {
    source.destroy();
    gunzip.destroy();
    tar.destroy();
  }
  return out;
}
