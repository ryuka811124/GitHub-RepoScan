import assert from "node:assert/strict";
import { test } from "node:test";
import { countFromLink } from "../lib/github.ts";
import { parseRepo } from "../lib/parse.ts";

test("accepts the usual ways of writing a repository", () => {
  for (const input of [
    "https://github.com/vercel/next.js",
    "http://www.github.com/vercel/next.js/",
    "github.com/vercel/next.js.git",
    "https://github.com/vercel/next.js/tree/canary/docs?x=1#top",
    "git@github.com:vercel/next.js.git",
    "  vercel/next.js  ",
  ]) {
    assert.deepEqual(parseRepo(input), { owner: "vercel", repo: "next.js" }, input);
  }
});

test("rejects anything that is not a GitHub repository", () => {
  for (const input of [
    "",
    "vercel",
    "https://github.com/vercel",
    "https://gitlab.com/a/b",
    "https://github.com.evil.com/a/b",
    "https://evil.com/github.com/a/b",
    "https://github.com/a/..",
    "a/b/c",
    "a/b%2f..",
    "-a/b",
  ]) {
    assert.equal(parseRepo(input), null, input);
  }
});

test("reads totals from pagination links", () => {
  const link = '<https://api.github.com/x?per_page=1&page=2>; rel="next", <https://api.github.com/x?per_page=1&page=6186>; rel="last"';
  assert.equal(countFromLink(link, 1), 6186);
  assert.equal(countFromLink(null, 1), 1);
  assert.equal(countFromLink(null, 0), 0);
});
