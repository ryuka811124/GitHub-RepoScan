import { respond } from "@/lib/http.ts";
import { scanRepo } from "@/lib/scan/index.ts";

export const maxDuration = 60;

export function GET(request: Request) {
  return respond(request, scanRepo, (result) => (result.verdict === "incomplete" ? 0 : 300));
}
