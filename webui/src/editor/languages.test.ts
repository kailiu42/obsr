import { syntaxTree } from "@codemirror/language";
import { EditorState, type Extension } from "@codemirror/state";
import { classHighlighter, highlightTree } from "@lezer/highlight";
import { expect, test } from "vitest";
import { diffSource, projectConfig, sourceFileLanguage } from "./languages";

function tokens(doc: string, language: Extension = []) {
  const state = EditorState.create({ doc, extensions: language });
  const tokens: [string, string][] = [];
  highlightTree(syntaxTree(state), classHighlighter, (from, to, classes) => {
    tokens.push([doc.slice(from, to).trim(), classes]);
  });
  return tokens;
}

test.each([
  ["_link", "<link/>", "link", "tok-typeName"],
  ["_SERVICE", "<services/>", "services", "tok-typeName"],
  ["_multibuild", "<multibuild/>", "multibuild", "tok-typeName"],
  ["project.XML", "<project/>", "project", "tok-typeName"],
  ["hello.spec", "Name: hello", "Name:", "tok-heading"],
  ["build.SH", "if true; then exit; fi", "if", "tok-keyword"],
  ["build.bash", "if true; then exit; fi", "if", "tok-keyword"],
  ["build.yaml", "build: hello", "build", "tok-atom"],
  ["build.YML", "build: hello", "build", "tok-atom"],
  ["build.json", '{"count": 3}', "3", "tok-number"],
])("%s selects the appropriate tokenization", (filename, doc, token, css) => {
  expect(tokens(doc, sourceFileLanguage(filename))).toContainEqual([
    token,
    css,
  ]);
});

test.each(["README", "json", "hello.spec.bak", "_service.txt"])(
  "%s remains plain text",
  (filename) => {
    expect(
      tokens("Name: hello\n%build\n<service/>", sourceFileLanguage(filename)),
    ).toEqual([]);
  },
);

test("prjconf separates directives, macro blocks, and comments", () => {
  const doc = [
    "  # prefer locally",
    "Prefer: hello",
    "  mACROS:",
    "%_target %{expand:%{_arch}}",
    "key: continued macro body",
    ":Macros",
    "%ifarch x86_64",
    "Optflags: -O2 %%escaped",
    "%endif",
  ].join("\n");
  expect(tokens(doc, projectConfig)).toEqual([
    ["# prefer locally", "tok-comment"],
    ["Prefer:", "tok-keyword"],
    ["mACROS:", "tok-heading"],
    ["%_target", "tok-macroName"],
    ["%{expand:%{_arch}}", "tok-macroName"],
    [":Macros", "tok-heading"],
    ["%ifarch", "tok-keyword"],
    ["Optflags:", "tok-keyword"],
    ["%endif", "tok-keyword"],
  ]);
});

test("unified diffs distinguish added and removed source", () => {
  const doc = "@@ -1 +1 @@\n-release: kirkstone\n+release: scarthgap";
  expect(tokens(doc, diffSource)).toEqual([
    ["@@ -1 +1 @@", "tok-meta"],
    ["-release: kirkstone", "tok-deleted"],
    ["+release: scarthgap", "tok-inserted"],
  ]);
});
