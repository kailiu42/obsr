import { xml } from "@codemirror/lang-xml";
import { StreamLanguage } from "@codemirror/language";
import { diff } from "@codemirror/legacy-modes/mode/diff";
import { json } from "@codemirror/legacy-modes/mode/javascript";
import { rpmSpec } from "@codemirror/legacy-modes/mode/rpm";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import { yaml } from "@codemirror/legacy-modes/mode/yaml";

export const xmlSource = xml();
const specSource = StreamLanguage.define(rpmSpec);
const shellSource = StreamLanguage.define(shell);
export const yamlSource = StreamLanguage.define(yaml);
export const diffSource = StreamLanguage.define(diff);
const jsonSource = StreamLanguage.define(json);

export const projectConfig = StreamLanguage.define({
  name: "prjconf",
  languageData: { commentTokens: { line: "#" } },
  startState: () => ({ inMacros: false }),
  token(stream, state) {
    if (stream.sol()) {
      stream.eatSpace();
      if (stream.eat("#")) {
        stream.skipToEnd();
        return "comment";
      }
      if (state.inMacros && stream.match(/^:Macros\s*$/iu)) {
        state.inMacros = false;
        return "heading";
      }
      if (!state.inMacros && stream.match(/^Macros:/iu)) {
        state.inMacros = true;
        return "heading";
      }
      if (
        (!state.inMacros && stream.match(/^[a-z][\w-]*\s*:/iu)) ||
        stream.match(
          /^%(?:if|ifn?arch|ifn?os|elif|elifarch|elifos|else|endif|define|global|undefine)\b/u,
        )
      ) {
        return "keyword";
      }
    }
    if (stream.match("%%")) return null;
    if (stream.match(/^%\w+/u)) return "macroName";
    if (stream.match("%{")) {
      let depth = 1;
      while (depth && !stream.eol()) {
        stream.eatWhile(/[^{}]/u);
        const brace = stream.next();
        if (brace === "{") depth++;
        else if (brace === "}") depth--;
      }
      return "macroName";
    }
    if (!stream.eatWhile(/[^%]/u)) stream.next();
    return null;
  },
});

export function sourceFileLanguage(filename: string) {
  const name = filename.toLowerCase();
  if (name === "_link" || name === "_service" || name === "_multibuild")
    return xmlSource;
  const dot = name.lastIndexOf(".");
  if (dot === -1) return undefined;
  switch (name.slice(dot)) {
    case ".xml":
      return xmlSource;
    case ".spec":
      return specSource;
    case ".sh":
    case ".bash":
      return shellSource;
    case ".yaml":
    case ".yml":
      return yamlSource;
    case ".json":
      return jsonSource;
  }
}
