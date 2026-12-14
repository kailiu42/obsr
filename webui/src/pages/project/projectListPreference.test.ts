import { expect, test } from "vitest";
import { parseProjectListAll } from "./projectListPreference";

test.each([
  [true, true],
  ["true", true],
  [1, true],
  ["1", true],
  [false, false],
  ["false", false],
  [0, false],
  ["0", false],
  [undefined, undefined],
  ["", undefined],
  ["yes", undefined],
  [2, undefined],
  [[true, false], undefined],
])("parses the Projects URL override %j as %j", (value, expected) => {
  expect(parseProjectListAll(value)).toBe(expected);
});
