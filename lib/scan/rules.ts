import type { Match, Severity } from "../types.ts";

type Hit = { index: number };
type Rule = {
  id: string;
  title: string;
  explanation: string;
  severity: Severity;
  /** Severity in documentation, where commands are usually only examples. Defaults to "low". */
  docSeverity?: Severity;
  applies?: (path: string) => boolean;
  /** The rule can only match text containing one of these. Skipping the rest keeps large repositories fast. */
  hints?: string[];
  find: (text: string, path: string) => Hit | null;
};

const DOC = /\.(?:md|mdx|markdown|rst|adoc|txt|html?)$|(?:^|\/)(?:license|changelog|readme)[^/]*$/i;
const CODE = /\.(?:[cm]?[jt]sx?|vue|svelte|py|pyw|php|rb|go|rs|java|kt|cs|c|cc|cpp|h|hpp|sh|bash|zsh|ps1|psm1|bat|cmd|vbs|lua|pl|swift|sol)$/i;
const JS = /\.(?:[cm]?[jt]sx?|vue|svelte|html?)$/i;
const WORKFLOW = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;

const first = (text: string, ...patterns: RegExp[]): Hit | null => {
  for (const pattern of patterns) {
    const match = pattern.exec(text);
    if (match) return { index: match.index };
  }
  return null;
};

const EXFIL = /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|axios\.post|requests\.post|FormData\(/;
const FETCHES = /\b(?:curl|wget|iwr|invoke-webrequest|mshta|certutil|bitsadmin)\b/i;
const HIDES = /\bbase64\b|\batob\(|\|\s*(?:ba|z)?sh\b|\biex\b|powershell[^\n]{0,80}-e(?:nc)?\b/i;

/** Text after a gap this wide is pushed off the right edge of an editor. */
const WIDE_GAP = " ".repeat(200);

export const rules: Rule[] = [
  {
    id: "reverse-shell",
    hints: ["/dev/tcp/", "/dev/udp/", "/bin/sh", "/bin/bash", "cmd", "os.dup2("],
    title: "Opens a remote shell",
    explanation: "Gives someone on another machine a command line on the computer that runs this code.",
    severity: "high",
    find: (text) =>
      first(
        text,
        /\b(?:ba|z|k)?sh\s+-i\s[^\n]{0,20}\/dev\/(?:tcp|udp)\//,
        /\bnc(?:at)?(?:\.exe)?\s[^\n]{0,60}\s?-[a-z]{0,6}e\s+(?:\/bin\/(?:ba)?sh|cmd(?:\.exe)?)\b/,
        /socket\.socket\([\s\S]{0,400}?os\.dup2\([\s\S]{0,300}?(?:\/bin\/(?:ba)?sh|pty\.spawn)/,
      ),
  },
  {
    id: "encoded-powershell",
    title: "Runs a hidden or encoded PowerShell command",
    explanation: "The command is disguised or its window is hidden, a common way to install malware on Windows.",
    severity: "high",
    find: (text) =>
      first(
        text,
        /powershell(?:\.exe)?[^\n]{0,200}\s-e(?:nc|ncodedcommand|c)?\s+["']?[A-Za-z0-9+/=]{60}/i,
        /powershell(?:\.exe)?[^\n]{0,120}\s-w(?:in|indowstyle)?\s+(?:hidden|1)\b[^\n]{0,200}(?:downloadstring|downloadfile|invoke-webrequest|\biwr\b|\birm\b)/i,
      ),
  },
  {
    id: "decode-and-run",
    hints: ["atob", "Buffer.from", "b64decode", "zlib", "marshal", "fromhex", "<?"],
    title: "Decodes hidden code and runs it",
    explanation: "The real code is stored in encoded form, so a reader cannot see what will run.",
    severity: "high",
    find: (text) =>
      first(
        text,
        /\b(?:eval|Function|execSync)\s*\(\s*atob\s*\(/,
        /\b(?:eval|Function|execSync)\s*\(\s*Buffer\.from\s*\([^)\n]{1,5000},\s*['"](?:base64|hex)['"]/,
        /\bexec\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.b64decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|__import__\s*\(\s*['"](?:base64|zlib|marshal)['"])/,
        /\b(?:eval|assert)\s*\(\s*@?(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i,
      ),
  },
  {
    id: "download-and-run",
    hints: ["curl", "wget", "requests.get", "urlopen"],
    title: "Downloads code and runs it immediately",
    explanation: "Whoever controls the remote address can change what runs at any time.",
    severity: "high",
    find: (text) =>
      first(
        text,
        /\bexec\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)\s*\(/,
        /\b(?:curl|wget)\s[^\n|;]{0,200}https?:\/\/(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}[^\n]{0,200}(?:\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|chmod\s+(?:\+x|777))/,
      ),
  },
  {
    id: "eval-response",
    title: "Runs text received from a server",
    explanation: "The server's reply is executed as code. Some older libraries do this legitimately, so check the address.",
    severity: "medium",
    applies: (path) => JS.test(path),
    find: (text) =>
      first(text, /\b(?:eval|new Function|Function\.constructor)\s*\([^\n()]{0,60}(?:\.data\b|responseText|response\.body)/),
  },
  {
    id: "web-shell",
    hints: ["$_"],
    title: "Web shell",
    explanation: "Runs commands sent in a web request, which gives a visitor control of the server.",
    severity: "high",
    find: (text) =>
      first(text, /\b(?:eval|assert|system|shell_exec|passthru|popen|proc_open)\s*\(\s*@?\$_(?:GET|POST|REQUEST|COOKIE)\b/i),
  },
  {
    id: "offscreen-code",
    title: "Code pushed out of sight",
    explanation: "A long run of spaces hides code past the edge of the editor. Fake job-interview projects use this trick.",
    severity: "high",
    applies: (path) => CODE.test(path),
    find: (text) => {
      for (let at = text.indexOf(WIDE_GAP); at !== -1; at = text.indexOf(WIDE_GAP, at + 1)) {
        let end = at + WIDE_GAP.length;
        while (text[end] === " ") end++;
        const lineStart = text.lastIndexOf("\n", at) + 1;
        const visible = text.slice(lineStart, at).trim();
        const hidden = text.slice(end, end + 400).split("\n")[0];
        if (visible && /\b(?:eval|require|import|exec|spawn|atob|fromCharCode|global)\b|_0x[a-f0-9]{4}/.test(hidden)) {
          return { index: end };
        }
        at = end;
      }
      return null;
    },
  },
  {
    id: "invisible-text",
    title: "Data hidden in invisible characters",
    explanation: "Long runs of invisible Unicode characters can carry code that no editor displays.",
    severity: "high",
    docSeverity: "medium",
    find: (text) => first(text, /(?:[\u{E0100}-\u{E01EF}]|[\uFE00-\uFE0F]){10}|[\u{E0020}-\u{E007E}]{12}/u),
  },
  {
    id: "bidi-text",
    title: "Text-direction characters in code",
    explanation: "These invisible characters can make code read differently from how it runs. They are normal in right-to-left text.",
    severity: "medium",
    applies: (path) => CODE.test(path),
    find: (text) => first(text, /[\u202A\u202B\u202D\u202E\u2066-\u2068]/),
  },
  {
    id: "obfuscated-js",
    title: "Deliberately scrambled JavaScript",
    explanation: "An obfuscator renamed everything to hide what the code does. Ordinary minified files do not look like this.",
    severity: "medium",
    applies: (path) => JS.test(path),
    find: (text) => {
      const names = text.match(/\b_0x[a-f0-9]{4,6}\b/g);
      return names && names.length >= 30 ? { index: text.indexOf(names[0]) } : null;
    },
  },
  {
    id: "obfuscated-js-system",
    title: "Scrambled JavaScript that reaches the system",
    explanation: "Obfuscated code that also starts programs or reads files. There is rarely an honest reason to hide this.",
    severity: "high",
    applies: (path) => JS.test(path),
    find: (text) => {
      const names = text.match(/\b_0x[a-f0-9]{4,6}\b/g);
      if (!names || names.length < 30) return null;
      return first(text, /child_process|\brequire\s*\(\s*['"](?:node:)?(?:fs|os)['"]/);
    },
  },
  {
    id: "credential-theft",
    hints: ["Login Data", "Local Extension Settings", "User Data", "Local State"],
    title: "Collects saved passwords or crypto wallets",
    explanation: "Reads browser password or wallet storage and also contains code that sends data out.",
    severity: "high",
    find: (text) => {
      if (!EXFIL.test(text)) return null;
      const passwords = /Login Data/.test(text) && /CryptUnprotectData|Local State|os_crypt/.test(text);
      if (passwords) return first(text, /Login Data/);
      // Browser extension IDs of MetaMask, Phantom, TronLink and Coinbase Wallet.
      const wallets = /nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|ibnejdfjmmkpcnlpebklmnkoeoihofec|hnfanknocfeofbddgcijnmhnfnkdnaad/;
      return /Local Extension Settings|User Data|Local State/.test(text) ? first(text, wallets) : null;
    },
  },
  {
    id: "crypto-miner",
    hints: ["stratum+", "CoinHive"],
    title: "Cryptocurrency mining",
    explanation: "Connects to a mining pool. Expected in a mining project, a warning sign anywhere else.",
    severity: "medium",
    find: (text) => first(text, /stratum\+(?:tcp|ssl):\/\/[A-Za-z0-9]/, /CoinHive\.(?:Anonymous|User)\(/),
  },
  {
    id: "workflow-secrets",
    title: "Build workflow sends out every secret",
    explanation: "A GitHub Actions workflow gathers all repository secrets and transmits or encodes them.",
    severity: "high",
    applies: (path) => WORKFLOW.test(path),
    find: (text) => (/\bcurl\b|\bwget\b|webhook|base64/i.test(text) ? first(text, /toJSON\(\s*secrets\s*\)/i) : null),
  },
  {
    id: "shai-hulud",
    title: "Files left by the Shai-Hulud worm",
    explanation: "These file names match a worm that spread through npm packages and stole developer credentials.",
    severity: "high",
    applies: (path) => /(?:^|\/)(?:shai-hulud[^/]*\.ya?ml|bun_environment\.js|setup_bun\.js)$/i.test(path),
    find: () => ({ index: 0 }),
  },
  {
    id: "editor-autorun",
    title: "Runs when the folder is opened in VS Code",
    explanation: "A task starts as soon as the project is opened and trusted.",
    severity: "medium",
    applies: (path) => /(?:^|\/)\.vscode\/tasks\.json$/i.test(path),
    find: (text) => (FETCHES.test(text) || HIDES.test(text) ? null : first(text, /"runOn"\s*:\s*"folderOpen"/)),
  },
  {
    id: "editor-autorun-download",
    title: "Downloads or decodes code when opened in VS Code",
    explanation: "Opening and trusting the folder is enough to fetch and run remote code.",
    severity: "high",
    applies: (path) => /(?:^|\/)\.vscode\/tasks\.json$/i.test(path),
    find: (text) => (FETCHES.test(text) || HIDES.test(text) ? first(text, /"runOn"\s*:\s*"folderOpen"/) : null),
  },
  {
    id: "install-script",
    title: "Install script fetches or hides code",
    explanation: "Running npm install would run this command automatically.",
    severity: "medium",
    applies: (path) => /(?:^|\/)package\.json$/.test(path),
    find: (text) => {
      const script = installScript(text);
      return script && (FETCHES.test(script) || /\bnode\s+-e\b/.test(script)) && !HIDES.test(script)
        ? first(text, /"(?:pre|post)?install"\s*:/)
        : null;
    },
  },
  {
    id: "install-script-hidden",
    title: "Install script runs downloaded or encoded code",
    explanation: "Running npm install would execute hidden or remote code without asking.",
    severity: "high",
    applies: (path) => /(?:^|\/)package\.json$/.test(path),
    find: (text) => (HIDES.test(installScript(text)) ? first(text, /"(?:pre|post)?install"\s*:/) : null),
  },
  {
    id: "setup-py-network",
    title: "Python installer downloads and runs something",
    explanation: "Installing this package with pip would contact a server and start a program.",
    severity: "medium",
    applies: (path) => /(?:^|\/)setup\.py$/.test(path),
    find: (text) =>
      /\bos\.system\(|\bsubprocess\.|\bexec\(/.test(text)
        ? first(text, /\burlopen\(|\burlretrieve\(|\brequests\.get\(/)
        : null,
  },
  {
    id: "password-archive",
    title: "Instructions to open a password-protected download",
    explanation: "A password stops antivirus software from looking inside. Fake cracks and cheats are often shared this way.",
    severity: "medium",
    docSeverity: "medium",
    applies: (path) => /(?:^|\/)readme[^/]*$/i.test(path),
    find: (text) =>
      /https?:\/\/[^\s)"']{1,300}\.(?:zip|rar|7z)\b/i.test(text)
        ? first(text, /\b(?:archive|zip|rar|file|unzip|extract)[^\n]{0,20}\bpass(?:word)?\b\s*[:\-–=][^\n]{1,40}/i, /^\W{0,6}pass(?:word)?\s*[:\-–=]\s*\S+\W*$/im)
        : null,
  },
];

function installScript(packageJson: string): string {
  try {
    const { scripts } = JSON.parse(packageJson) as { scripts?: Record<string, unknown> };
    return ["preinstall", "install", "postinstall"].map((name) => String(scripts?.[name] ?? "")).join("\n");
  } catch {
    return "";
  }
}

export function locate(text: string, index: number): { line: number; excerpt: string } {
  let line = 1;
  for (let at = text.indexOf("\n"); at !== -1 && at < index; at = text.indexOf("\n", at + 1)) line++;
  const lineStart = text.lastIndexOf("\n", index - 1) + 1;
  const lineEnd = text.indexOf("\n", index);
  const from = index - lineStart > 60 ? index - 20 : lineStart;
  const excerpt = text
    .slice(from, Math.min(lineEnd === -1 ? text.length : lineEnd, from + 180))
    .replaceAll("\t", " ")
    .replace(/[\p{Cf}\p{Cc}\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu, "·")
    .trim();
  return { line, excerpt };
}

export function scanText(path: string, text: string): Match[] {
  const isDoc = DOC.test(path);
  const matches: Match[] = [];
  for (const rule of rules) {
    if (rule.applies && !rule.applies(path)) continue;
    if (rule.hints && !rule.hints.some((hint) => text.includes(hint))) continue;
    const hit = rule.find(text, path);
    if (!hit) continue;
    matches.push({
      id: rule.id,
      title: isDoc ? `${rule.title} (in documentation)` : rule.title,
      explanation: rule.explanation,
      severity: isDoc ? (rule.docSeverity ?? "low") : rule.severity,
      location: { path, ...locate(text, hit.index) },
    });
  }
  return matches;
}
