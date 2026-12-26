"use client";

import Image from "next/image";
import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { parseRepo } from "@/lib/parse.ts";
import type { RepoInfo, ScanResult } from "@/lib/types.ts";
import logo from "@/public/logo.png";
import { Facts, RepoTitle } from "./Facts.tsx";
import { ScanDetails, VerdictBanner } from "./ScanReport.tsx";

export type Load<T> = { state: "loading" } | { state: "done"; data: T } | { state: "failed"; message: string };

async function load<T>(url: string, signal: AbortSignal): Promise<Load<T>> {
  try {
    const res = await fetch(url, { signal });
    const body = await res.json().catch(() => null);
    if (res.ok && body) return { state: "done", data: body as T };
    return {
      state: "failed",
      message: body?.error ?? (res.status === 504 ? "This took too long to finish. Try again." : "The server returned an error. Try again."),
    };
  } catch {
    return { state: "failed", message: "Could not reach the server. Check your connection and try again." };
  }
}

export function Analyzer() {
  const [input, setInput] = useState("");
  const [inputError, setInputError] = useState<string | null>(null);
  const [target, setTarget] = useState<string | null>(null);
  const [info, setInfo] = useState<Load<RepoInfo>>({ state: "loading" });
  const [scan, setScan] = useState<Load<ScanResult>>({ state: "loading" });
  const running = useRef<AbortController | null>(null);

  const analyze = useCallback((value: string) => {
    const ref = parseRepo(value);
    if (!ref) {
      setInputError(
        value.trim()
          ? "That is not a GitHub repository link. It should look like https://github.com/owner/name."
          : "Paste a GitHub repository link first.",
      );
      return;
    }
    const name = `${ref.owner}/${ref.repo}`;
    running.current?.abort();
    const controller = new AbortController();
    running.current = controller;

    setInputError(null);
    setTarget(name);
    setInfo({ state: "loading" });
    setScan({ state: "loading" });
    window.history.replaceState(null, "", `?repo=${name}`);

    const query = `?repo=${encodeURIComponent(name)}`;
    const keep = <T,>(set: (value: T) => void) => (value: T) => {
      if (!controller.signal.aborted) set(value);
    };
    load<RepoInfo>(`/api/repo${query}`, controller.signal).then(keep(setInfo));
    load<ScanResult>(`/api/scan${query}`, controller.signal).then(keep(setScan));
  }, []);

  // A shared link such as /?repo=owner/name starts the analysis on arrival.
  useEffect(() => {
    const shared = new URLSearchParams(window.location.search).get("repo");
    if (shared) {
      setInput(shared.includes("github.com") ? shared : `https://github.com/${shared}`);
      analyze(shared);
    }
    return () => running.current?.abort();
  }, [analyze]);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    analyze(input);
  };

  const busy = target !== null && (info.state === "loading" || scan.state === "loading");
  // The same problem, such as a repository that does not exist, is only reported once.
  const sameFailure = info.state === "failed" && scan.state === "failed" && info.message === scan.message;

  return (
    <>
      <header className={target ? "hero compact" : "hero"}>
        <div className="wrap">
          <Image className="logo" src={logo} alt="" sizes="(max-width: 48rem) 11rem, 27rem" preload />
          <div className="intro">
            <h1>GitHub Repo Scan</h1>
            <p>See a repository’s history and check its files for malware before you clone it.</p>
          </div>
          <form onSubmit={submit} noValidate>
            <label htmlFor="repo">Repository link</label>
            <div className="field">
              <input
                id="repo"
                type="url"
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://github.com/owner/name"
                value={input}
                onChange={(event) => setInput(event.target.value)}
                aria-invalid={inputError !== null}
                aria-describedby={inputError ? "repo-error" : undefined}
              />
              <button type="submit" disabled={busy}>
                {busy ? "Analyzing…" : "Analyze"}
              </button>
            </div>
            {inputError && (
              <p id="repo-error" className="error" role="alert">
                {inputError}
              </p>
            )}
          </form>
        </div>
      </header>

      {target && (
        <main className="wrap" aria-busy={busy}>
          {sameFailure ? (
            <p className="failure" role="alert">
              {info.message}
            </p>
          ) : (
            <>
              <RepoTitle target={target} info={info} />
              <VerdictBanner scan={scan} />
              <Facts info={info} />
              {scan.state === "done" && <ScanDetails result={scan.data} />}
            </>
          )}
        </main>
      )}
    </>
  );
}
