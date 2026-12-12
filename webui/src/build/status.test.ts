import { expect, it } from "vitest";
import draft from "../../openapi/ui-api-v1.p1-draft.json";
import { buildCodes, buildStatuses } from "./status";

it("offers every build result as a filter with an explanation and visual state", () => {
  expect(new Set(buildCodes)).toEqual(
    new Set(draft.components.schemas.BuildCode.enum),
  );
  for (const code of buildCodes) {
    expect(buildStatuses[code].description).toMatch(/\S/);
    expect(buildStatuses[code].tone).toMatch(/\S/);
  }
});
