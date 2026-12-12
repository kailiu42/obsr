import { describe, expect, it } from "vitest";
import authoritative from "../../openapi/ui-api-v1.json";
import draft from "../../openapi/ui-api-v1.p1-draft.json";

function operationIds(paths: Record<string, Record<string, unknown>>) {
  const ids: string[] = [];
  for (const path of Object.values(paths)) {
    for (const operation of Object.values(path)) {
      if (
        typeof operation === "object" &&
        operation !== null &&
        "operationId" in operation &&
        typeof operation.operationId === "string"
      ) {
        ids.push(operation.operationId);
      }
    }
  }
  return ids;
}

describe.skip("等待 OBSR-28：权威 UI API 覆盖 P1 草案操作", () => {
  const published = operationIds(authoritative.paths);

  it.each(operationIds(draft.paths))("publishes %s", (operationId) => {
    expect(published).toContain(operationId);
  });
});
