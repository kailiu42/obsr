import { expect, test } from "vitest";
import { groupDiagnostics } from "./diagnostics";

test("splits known diagnostics without splitting provider candidates or dropping unknown lines", () => {
  expect(
    groupDiagnostics(
      "nothing provides libfoo, nothing provides libbar\r\n" +
        "have choice for libbaz: baz-a, baz-b\n\n" +
        "libfoo conflicts with libbar\nsolver stopped, retry later",
    ),
  ).toEqual([
    ["nothing provides libfoo", "nothing provides libbar"],
    ["have choice for libbaz: baz-a, baz-b"],
    ["libfoo conflicts with libbar"],
    ["solver stopped, retry later"],
  ]);
});
