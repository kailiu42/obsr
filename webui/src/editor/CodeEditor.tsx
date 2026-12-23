import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import {
  type Language,
  type LanguageSupport,
  syntaxHighlighting,
} from "@codemirror/language";
import { searchKeymap } from "@codemirror/search";
import { Compartment, EditorState } from "@codemirror/state";
import {
  EditorView,
  highlightSpecialChars,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { classHighlighter } from "@lezer/highlight";
import { type Ref, useImperativeHandle, useLayoutEffect, useRef } from "react";
import palette from "./editor-highlight.css?inline";

const tokenStyles = new CSSStyleSheet();
tokenStyles.replaceSync(palette);

// Chromium can copy a selected token's color into a new inline style when
// replacing rich text. Apply plain replacements through CodeMirror instead.
const replaceSelectedText = EditorView.domEventHandlers({
  beforeinput(event, view) {
    if (
      event.inputType !== "insertText" ||
      !event.cancelable ||
      event.isComposing ||
      !event.data ||
      view.state.readOnly ||
      view.state.selection.main.empty
    )
      return false;
    view.dispatch({
      ...view.state.replaceSelection(event.data),
      userEvent: "input.type",
      scrollIntoView: true,
    });
    return true;
  },
});

const theme = EditorView.theme({
  "&": {
    height: "clamp(15rem, 55vh, 52rem)",
    border: "1px solid var(--border)",
    backgroundColor: "var(--background)",
    color: "var(--foreground)",
  },
  "&.cm-focused": {
    outline: "2px solid var(--focus)",
    outlineOffset: "2px",
  },
  ".cm-scroller": { fontFamily: "var(--font-mono)", lineHeight: "1.5" },
  ".cm-content": { caretColor: "var(--foreground)" },
  ".cm-gutters": {
    backgroundColor: "var(--muted)",
    color: "var(--muted-text)",
    borderColor: "var(--border)",
  },
  ".cm-panels": {
    backgroundColor: "var(--muted)",
    color: "var(--foreground)",
  },
  ".cm-panels-top, .cm-panels-bottom": {
    borderColor: "var(--border)",
  },
  ".cm-textfield": {
    backgroundColor: "var(--background)",
    borderColor: "var(--focus)",
    color: "var(--foreground)",
  },
  ".cm-button": {
    background: "var(--background)",
    borderColor: "var(--focus)",
    color: "var(--foreground)",
    "&:hover": { background: "var(--accent)" },
  },
  ".cm-textfield:focus-visible, .cm-button:focus-visible": {
    outline: "2px solid var(--focus)",
    outlineOffset: "2px",
  },
  ".cm-searchMatch": {
    backgroundColor: "light-dark(#fff2ba, #2b463f)",
  },
  ".cm-searchMatch.cm-searchMatch-selected": {
    backgroundColor: "light-dark(#ffd6af, #49394b)",
  },
  ".cm-line": { paddingInline: "0.75rem" },
});
const mode = new Compartment();
const highlighting = syntaxHighlighting(classHighlighter);
const specialCharacters = highlightSpecialChars({
  addSpecialChars: /\p{Cf}/gu,
  render(_code, description, placeholder) {
    const glyph = document.createElement("span");
    glyph.className = "cm-specialChar";
    glyph.textContent = placeholder;
    glyph.setAttribute("role", "img");
    glyph.setAttribute("aria-label", description ?? placeholder);
    if (description !== null) glyph.title = description;
    return glyph;
  },
});
const bindings = keymap.of([
  ...defaultKeymap,
  ...historyKeymap,
  ...searchKeymap,
]);

export type EditorHandle = { read: () => string };

type Props = {
  ref?: Ref<EditorHandle>;
  label: string;
  initialContent: string;
  language?: Language | LanguageSupport;
  editable: boolean;
  validationError?: string;
  documentTheme?: boolean;
};

export function CodeEditor({
  ref,
  label,
  initialContent,
  language,
  editable,
  validationError,
  documentTheme,
}: Props) {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  useImperativeHandle(
    ref,
    () => ({ read: () => view.current!.state.sliceDoc() }),
    [],
  );

  useLayoutEffect(() => {
    const node = host.current!;
    let root = node.shadowRoot;
    if (!root) {
      // Share a static sheet across shadow trees, like CodeMirror's own theme.
      root = node.attachShadow({ mode: "open", delegatesFocus: true });
      root.adoptedStyleSheets = [tokenStyles];
    }
    const editor = new EditorView({
      root,
      parent: root,
      doc: initialContent,
      extensions: [
        theme,
        lineNumbers(),
        specialCharacters,
        history(),
        bindings,
        ...(language ? [language, highlighting, replaceSelectedText] : []),
        mode.of([]),
      ],
    });
    view.current = editor;
    return () => {
      editor.destroy();
      view.current = null;
    };
  }, [initialContent, language]);

  useLayoutEffect(() => {
    const editor = view.current!;
    editor.dispatch({
      effects: mode.reconfigure([
        EditorState.readOnly.of(!editable),
        EditorView.editable.of(editable),
        EditorView.contentAttributes.of({
          role: "textbox",
          "aria-multiline": "true",
          "aria-label": label,
          "aria-readonly": String(!editable),
          "aria-invalid": String(!!validationError),
          ...(validationError ? { "aria-description": validationError } : {}),
          tabindex: "0",
        }),
      ]),
    });
    if (editable) editor.focus();
  }, [initialContent, language, label, editable, validationError]);

  return (
    <div
      className="source-editor"
      data-document-editor={documentTheme ? "" : undefined}
      ref={host}
    />
  );
}
