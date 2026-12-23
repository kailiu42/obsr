import { expect, test } from "vitest";
import { isKirkstone } from "./yoctoRelease";

test.each([
  "version: 1\nrelease: kirkstone",
  "  version: 1\r\n  'release': 'kirkstone' # LTS\r\n",
  '---\n# composition\n"release": "kirkstone"\n',
  "\uFEFFrelease: kirkstone\nversion: 1",
])("recognizes a literal top-level kirkstone release in %j", (content) => {
  expect(isKirkstone(content)).toBe(true);
});

test.each([
  "",
  "release: scarthgap",
  "release: kirkstone-next",
  "release: kirkstone#suffix",
  "# release: kirkstone\nrelease: scarthgap",
  "repositories:\n  release: kirkstone\nrelease: scarthgap",
  "description: |\n  release: kirkstone\nrelease: scarthgap",
])("does not show the advisory for %j", (content) => {
  expect(isKirkstone(content)).toBe(false);
});
