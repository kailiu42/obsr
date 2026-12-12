import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { xml } from "@codemirror/lang-xml";
import {
  defaultHighlightStyle,
  syntaxHighlighting,
} from "@codemirror/language";
import { searchKeymap } from "@codemirror/search";
import { Compartment, EditorState } from "@codemirror/state";
import { EditorView, keymap, lineNumbers } from "@codemirror/view";
import { type Ref, useImperativeHandle, useLayoutEffect, useRef } from "react";

const theme = EditorView.theme({
  "&": {
    height: "clamp(15rem, 55vh, 52rem)",
    border: "1px solid var(--bs-border-color)",
    backgroundColor: "var(--bs-body-bg)",
  },
  "&.cm-focused": {
    outline: "2px solid var(--focus-color)",
    outlineOffset: "2px",
  },
  ".cm-scroller": { fontFamily: "var(--bs-font-monospace)", lineHeight: "1.5" },
  ".cm-gutters": { backgroundColor: "#f8f9fa", color: "#495057" },
  ".cm-line": { paddingInline: "0.75rem" },
});
const mode = new Compartment();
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
  language: "xml" | "text";
  editable: boolean;
  validationError?: string;
};

export function CodeEditor({
  ref,
  label,
  initialContent,
  language,
  editable,
  validationError,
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
    // A shadow root lets CodeMirror adopt stylesheets under the site's strict CSP.
    const root =
      node.shadowRoot ??
      node.attachShadow({ mode: "open", delegatesFocus: true });
    const editor = new EditorView({
      root,
      parent: root,
      doc: initialContent,
      extensions: [
        theme,
        lineNumbers(),
        history(),
        bindings,
        language === "xml"
          ? [xml(), syntaxHighlighting(defaultHighlightStyle)]
          : [],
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

  return <div className="source-editor" ref={host} />;
}
