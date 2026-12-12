import createClient from "openapi-fetch";
import { clientOptions, sessionMiddleware } from "./client";
import type { components, paths } from "./draft.gen";

export type Schema = components["schemas"];
export const draftApi = createClient<paths>(clientOptions);
draftApi.use(sessionMiddleware);

// The shared middleware throws ProblemError for non-success responses.
export function unwrap<T>({ data }: { data?: T }): T {
  if (data === undefined) throw new Error("Missing API response");
  return data;
}
