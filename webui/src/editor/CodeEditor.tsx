import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import {
  type Language,
  type LanguageSupport,
  syntaxHighlighting,
} from "@codemirror/language";
import { searchKeymap } from "@codemirror/search";
import { Compartment, EditorState } from "@codemirror/state";
import { EditorView, keymap, lineNumbers } from "@codemirror/view";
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
    border: "1px solid var(--core-editor-border, var(--bs-border-color))",
    backgroundColor: "var(--core-editor-bg, var(--bs-body-bg))",
    color: "var(--core-editor-fg, inherit)",
  },
  "&.cm-focused": {
    outline: "2px solid var(--focus-color)",
    outlineOffset: "2px",
  },
  ".cm-scroller": { fontFamily: "var(--bs-font-monospace)", lineHeight: "1.5" },
  ".cm-content": { caretColor: "var(--core-editor-fg, black)" },
  ".cm-gutters": {
    backgroundColor: "var(--core-editor-gutter-bg, #f8f9fa)",
    color: "var(--core-editor-gutter-fg, #495057)",
    borderColor: "var(--core-editor-border, #ddd)",
  },
  ".cm-panels": {
    backgroundColor: "var(--core-editor-gutter-bg, #f5f5f5)",
    color: "var(--core-editor-fg, black)",
  },
  ".cm-panels-top, .cm-panels-bottom": {
    borderColor: "var(--core-editor-border, #ddd)",
  },
  ".cm-textfield": {
    backgroundColor: "var(--core-editor-bg, white)",
    borderColor: "var(--core-editor-control-border, silver)",
  },
  ".cm-button": {
    backgroundImage:
      "linear-gradient(var(--core-editor-bg, #eff1f5), var(--core-editor-gutter-bg, #d9d9df))",
    borderColor: "var(--core-editor-control-border, #888)",
    "&:active": {
      backgroundImage:
        "linear-gradient(var(--core-editor-gutter-bg, #b4b4b4), var(--core-editor-bg, #d0d3d6))",
    },
  },
  ".cm-searchMatch": {
    backgroundColor: "var(--core-editor-search-match, #ffff0054)",
  },
  ".cm-searchMatch.cm-searchMatch-selected": {
    backgroundColor: "var(--core-editor-search-current, #ff6a0054)",
  },
  ".cm-line": { paddingInline: "0.75rem" },
});
const mode = new Compartment();
const highlighting = syntaxHighlighting(classHighlighter);
const bindings = keymap.of([
  ...defaultKeymap,
  ...historyKeymap,
  ...searchKeymap,
]);

export type EditorHandle = { read: () => string };

type Props = {
  ref: Ref<EditorHandle>;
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
