import type { Match } from "../types.ts";

export type BinaryKind = "program" | "archive" | "macro document";

const OFFICE_ZIP = /\.(?:docx|xlsx|pptx|odt|ods|odp|epub|vsdx|sketch|kra|ora|3mf|usdz|npz)$/i;
const MACRO_DOC = /\.(?:docm|dotm|xlsm|xltm|xlam|pptm)$/i;
const PROGRAM_ZIP = /\.(?:jar|war|apk|aar|xpi|crx|ipa|appx|msix|whl|nupkg|vsix)$/i;

/** Identifies files that text rules cannot read, by content rather than by name. */
export function identify(path: string, head: Buffer): BinaryKind | null {
  if (head.length < 4) return null;
  const magic = head.readUInt32BE(0);

  if (head[0] === 0x4d && head[1] === 0x5a && head.length >= 64) {
    const pe = head.readUInt32LE(60);
    if (pe + 4 > head.length || head.readUInt32LE(pe) === 0x4550) return "program";
  }
  if (magic === 0x7f454c46) return "program"; // ELF
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return "program"; // Mach-O
  if (magic === 0xcafebabe) return "program"; // Java class or universal Mach-O
  if (magic === 0xd0cf11e0) return /\.msi$/i.test(path) ? "program" : "macro document"; // OLE container
  if (magic === 0x504b0304) {
    if (MACRO_DOC.test(path)) return "macro document";
    if (PROGRAM_ZIP.test(path)) return "program";
    return OFFICE_ZIP.test(path) ? null : "archive";
  }
  if (magic === 0x52617221 || magic === 0x377abcaf) return "archive"; // RAR, 7z
  if (head[0] === 0x1f && head[1] === 0x8b) return "archive"; // gzip
  if (magic === 0xfd377a58 || head.toString("latin1", 0, 3) === "BZh") return "archive"; // xz, bzip2
  if (/\.(?:pyc|pyo|dex|lnk)$/i.test(path)) return "program";
  return null;
}

const HARMLESS_NAME = /\.(?:png|jpe?g|gif|webp|ico|svg|pdf|docx?|xlsx?|txt|md|mp[34]|csv|json|woff2?|ttf|css)$/i;
const DOUBLE_NAME = /\.(?:pdf|docx?|xlsx?|jpe?g|png|gif|txt|mp[34])\.(?:exe|scr|com|pif|lnk|vbs|bat)$/i;

export function scanBinary(path: string, head: Buffer, kind: BinaryKind | null): Match[] {
  const matches: Match[] = [];
  if ((kind === "program" && HARMLESS_NAME.test(path)) || DOUBLE_NAME.test(path)) {
    matches.push({
      id: "disguised-program",
      severity: "high",
      title: "Program disguised as another type of file",
      explanation: "The name suggests a document or image, but opening it would run a program.",
      location: { path },
    });
  }
  if (kind === "archive" && head.length > 8 && head.readUInt32BE(0) === 0x504b0304 && (head[6] & 1) === 1) {
    matches.push({
      id: "encrypted-archive",
      severity: "medium",
      title: "Password-protected archive",
      explanation: "Its contents cannot be checked by this scan or by antivirus software.",
      location: { path },
    });
  }
  return matches;
}

/** The standard harmless file for testing antivirus tools. Split so this source is not itself detected. */
const EICAR = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].join("");

export function isEicar(content: Buffer): boolean {
  return content.length <= 128 && content.toString("latin1").startsWith(EICAR);
}
