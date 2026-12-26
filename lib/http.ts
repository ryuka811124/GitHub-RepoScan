import { ApiError } from "./github.ts";
import { parseRepo, type RepoRef } from "./parse.ts";

/** Shared request handling: validate the input, run the work, and return errors as readable JSON. */
export async function respond<T>(
  request: Request,
  work: (ref: RepoRef) => Promise<T>,
  cacheSeconds: (result: T) => number,
): Promise<Response> {
  const ref = parseRepo(new URL(request.url).searchParams.get("repo") ?? "");
  if (!ref) {
    return Response.json(
      { error: "That is not a GitHub repository link. It should look like https://github.com/owner/name." },
      { status: 400 },
    );
  }
  try {
    const result = await work(ref);
    const seconds = cacheSeconds(result);
    return Response.json(result, {
      headers: { "Cache-Control": seconds > 0 ? `public, max-age=0, s-maxage=${seconds}` : "no-store" },
    });
  } catch (error) {
    const known = error instanceof ApiError;
    if (!known) console.error(error);
    return Response.json(
      { error: known ? error.message : "Something went wrong on our side. Try again in a moment." },
      { status: known ? error.status : 500, headers: { "Cache-Control": "no-store" } },
    );
  }
}
