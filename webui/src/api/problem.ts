import type { components } from "./schema.gen";

export type Problem = components["schemas"]["Problem"] & { detail?: string };

function isProblem(value: unknown): value is Problem {
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    typeof value.type === "string" &&
    "title" in value &&
    typeof value.title === "string" &&
    "status" in value &&
    typeof value.status === "number" &&
    "code" in value &&
    typeof value.code === "string"
  );
}

export class ProblemError extends Error {
  readonly type: string;
  readonly status: number;
  readonly code: string;
  readonly detail?: string;

  constructor(problem: Problem, status = problem.status) {
    super(problem.title);
    this.name = "ProblemError";
    this.type = problem.type;
    this.status = status;
    this.code = problem.code;
    if (typeof problem.detail === "string") this.detail = problem.detail;
  }

  static async fromResponse(response: Response): Promise<ProblemError> {
    const mediaType = response.headers
      .get("content-type")
      ?.split(";", 1)[0]
      ?.trim()
      .toLowerCase();

    if (mediaType === "application/problem+json") {
      const body = await response.text();
      try {
        const problem: unknown = JSON.parse(body);
        if (isProblem(problem)) {
          return new ProblemError(problem, response.status);
        }
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
      }
    }

    return new ProblemError({
      type: "about:blank",
      title: `Request failed (HTTP ${response.status})`,
      status: response.status,
      code: "http_error",
    });
  }
}
