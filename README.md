# GitHub Repo Scan

<img src="public/logo.png" alt="GitHub Repo Scan logo" width="160">

GitHub Repo Scan is a web app that helps you decide whether to trust a public GitHub repository before you clone it. Paste a link and click **Analyze** to see the project's key facts, such as its age, activity and contributors, along with a malware check of its files. Nothing from the repository is run or saved.

**Try it: [github-reposcan.vercel.app](https://github-reposcan.vercel.app)**

Built with Next.js, React and TypeScript.

## What it shows

Project name, creation date, last push, default branch, commits, merges, branches and contributors.

- **Commits** and **merges** are counted on the default branch. Merges are merge commits. Merged pull requests are listed beside them, because squashed pull requests leave no merge commit.
- **Contributors** are people with a GitHub account. Commit emails with no account are listed separately.

## What the malware check does

1. Reads every file on the default branch and looks for malicious patterns: remote shells, hidden or encoded code, password theft, web shells, harmful install scripts and disguised programs.
2. Compares dependencies (npm, PyPI, crates.io, RubyGems) with the OpenSSF malicious-packages database.
3. Optionally looks up programs, archives and release downloads on VirusTotal by fingerprint. Files are never uploaded.

The result says "No malware found" only if everything was read. Anything skipped is listed. No scan can prove that code is safe: new or well-hidden malware can be missed, and security tools can be flagged for containing attack samples.

Not covered: other branches, older commits, submodules, Git LFS files, and the contents of archives.

## Run it locally

Needs Node.js 22.18 or newer.

```bash
npm install
cp .env.example .env.local   # then add your GitHub token
npm run dev
```

Open http://localhost:3000. Run the tests with `npm test`.

## Settings

| Variable | Needed | Purpose |
| --- | --- | --- |
| `GITHUB_TOKEN` | Strongly recommended | Raises GitHub's limit from 60 to 5,000 requests an hour. Each analysis uses about 8. |
| `VIRUSTOTAL_API_KEY` | Optional | Turns on antivirus lookups. The free plan is for non-commercial use. |
| `VIRUSTOTAL_MAX_LOOKUPS` | Optional | Lookups per scan. Defaults to 4. |

Create the GitHub token under Settings > Developer settings > Fine-grained tokens. Choose public repositories only and add no other permissions.
