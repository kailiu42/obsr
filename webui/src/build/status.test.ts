import { expect, it } from "vitest";
import { getBuildStatus } from "./status";

it.each(["new-status", "constructor", "__proto__"])(
  "uses a neutral presentation for the unrecognized code %s",
  (code) => {
    expect(getBuildStatus(code).tone).toBe("neutral");
  },
);

it("keeps the scheduler's known unknown result distinct from future codes", () => {
  expect(getBuildStatus("unknown").tone).not.toBe("neutral");
});
