import { getRepoInfo } from "@/lib/github.ts";
import { respond } from "@/lib/http.ts";

export const maxDuration = 60;

export function GET(request: Request) {
  return respond(request, getRepoInfo, (info) =>
    [info.commits, info.mergeCommits, info.branches, info.contributors].includes(null) ? 0 : 300,
  );
}
