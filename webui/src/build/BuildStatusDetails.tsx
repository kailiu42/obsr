import { Link } from "@tanstack/react-router";
import {
  createContext,
  use,
  useCallback,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import type { Schema } from "../api/client";
import { Button } from "../components/ui/button";
import { diagnosticGroups, groupDiagnostics } from "./diagnostics";
import { getBuildStatus } from "./status";

type TargetKey = Pick<Schema["TargetEvent"], "repository" | "arch">;
export type StatusSelection =
  | (TargetKey & { package?: string })
  | {
      package: string;
      repository?: never;
      arch?: never;
    };

type OpenDetails = (selection: StatusSelection, trigger: HTMLElement) => void;
const OpenDetailsContext = createContext<OpenDetails | null>(null);
const DetailsContext = createContext<{
  close: (restoreFocus: boolean) => void;
  selection: StatusSelection | null;
  project: string;
  targets: readonly Schema["TargetEvent"][] | undefined;
  rows: readonly Schema["ResultRow"][] | undefined;
} | null>(null);

export function useOpenBuildDetails() {
  return use(OpenDetailsContext);
}

export function BuildStatusDetailsScope({
  project,
  targets,
  rows,
  children,
}: {
  project: string;
  targets: readonly Schema["TargetEvent"][] | undefined;
  rows: readonly Schema["ResultRow"][] | undefined;
  children: ReactNode;
}) {
  const [selection, setSelection] = useState<StatusSelection | null>(null);
  const trigger = useRef<HTMLElement>(null);
  const fallback = useRef<HTMLDivElement>(null);
  const open = useCallback<OpenDetails>((selection, element) => {
    trigger.current = element;
    setSelection({ ...selection });
  }, []);
  const close = useCallback((restoreFocus: boolean) => {
    setSelection(null);
    if (restoreFocus) {
      (trigger.current?.isConnected
        ? trigger.current
        : fallback.current
      )?.focus();
    }
    trigger.current = null;
  }, []);
  const value = useMemo(
    () => ({ close, selection, project, targets, rows }),
    [close, selection, project, targets, rows],
  );
  return (
    <DetailsContext value={value}>
      <OpenDetailsContext value={open}>
        <div ref={fallback} tabIndex={-1} className="build-details-scope">
          {children}
        </div>
      </OpenDetailsContext>
    </DetailsContext>
  );
}

function CopyDetails({ text, label }: { text: string; label: string }) {
  const [feedback, setFeedback] = useState("");
  return (
    <span className="build-detail-actions">
      <Button
        type="button"
        size="sm"
        variant="outline"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            setFeedback("Copied");
          } catch {
            setFeedback(
              "Could not copy. Select the text and copy it manually.",
            );
          }
        }}
      >
        {label}
      </Button>
      <span role="status">{feedback}</span>
    </span>
  );
}

function StatusDiagnostic({
  target,
  code,
  details,
  project,
  pkg,
}: {
  target: TargetKey;
  code: string;
  details: string;
  project: string;
  pkg?: string;
}) {
  const { repository, arch } = target;
  const id = useId();
  const groups = code === "unresolvable" ? groupDiagnostics(details) : [];
  const params =
    pkg === undefined ? undefined : { project, package: pkg, repository, arch };
  return (
    <article className="build-detail-diagnostic">
      <h3>
        {repository} / {arch}
      </h3>
      <dl className="build-detail-meta">
        <div>
          <dt>Status</dt>
          <dd>{code}</dd>
        </div>
      </dl>
      <p>{getBuildStatus(code).description}</p>
      {params && (
        <div className="build-detail-actions">
          <Link
            className="body-link"
            to="/package/live_build_log/$project/$package/$repository/$arch"
            params={params}
          >
            Live Build Log
          </Link>
          <Link
            className="body-link"
            to="/package/binaries/$project/$package/$repository/$arch"
            params={params}
          >
            Binaries
          </Link>
        </div>
      )}
      {groups.some((items) => items.length > 0) && (
        <nav
          className="build-detail-actions"
          aria-label={`Diagnostics for ${repository} / ${arch}`}
        >
          {groups.map(
            (items, index) =>
              items.length > 0 && (
                <a className="body-link" key={index} href={`#${id}-${index}`}>
                  {diagnosticGroups[index]}
                </a>
              ),
          )}
        </nav>
      )}
      {groups.map(
        (items, index) =>
          items.length > 0 && (
            <div key={index}>
              <h4 id={`${id}-${index}`} tabIndex={-1}>
                {diagnosticGroups[index]}
              </h4>
              <ul>
                {items.map((item, index) => (
                  <li key={index}>
                    <span>{item}</span>{" "}
                    <CopyDetails
                      key={item}
                      text={item}
                      label={`Copy item ${index + 1}`}
                    />
                  </li>
                ))}
              </ul>
            </div>
          ),
      )}
      <h4>Original details</h4>
      <pre>{details}</pre>
      <CopyDetails key={details} text={details} label="Copy original details" />
    </article>
  );
}

export function BuildStatusDetails() {
  const context = use(DetailsContext);
  const selection = context?.selection;
  const close = context?.close;
  const project = context?.project;
  const row =
    selection?.package === undefined
      ? undefined
      : context?.rows?.find((row) => row.package === selection.package);
  const diagnostics = [];
  if (selection && project !== undefined) {
    for (const [column, target] of (context?.targets ?? []).entries()) {
      if (
        selection.repository !== undefined &&
        (target.repository !== selection.repository ||
          target.arch !== selection.arch)
      )
        continue;
      const code =
        selection.package === undefined ? target.state : row?.codes[column];
      const details =
        selection.package === undefined ? target.details : row?.details[column];
      if (code && details?.trim()) {
        diagnostics.push(
          <StatusDiagnostic
            key={JSON.stringify([target.repository, target.arch])}
            target={target}
            project={project}
            pkg={selection.package}
            code={code}
            details={details}
          />,
        );
      }
    }
  }
  const visible = diagnostics.length > 0;
  const panel = useRef<HTMLElement>(null);
  const lastFocused = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const title = useId();
  useLayoutEffect(() => {
    if (!selection) return;
    if (visible) heading.current?.focus();
    else {
      const active = document.activeElement;
      // Removing a focused diagnostic action can reset focus to the body.
      close?.(
        panel.current?.contains(active) === true ||
          (active === document.body &&
            lastFocused.current?.isConnected === false),
      );
    }
  }, [selection, visible, close]);
  if (!selection) return null;
  return (
    <section
      ref={panel}
      aria-labelledby={title}
      className="core-panel build-details"
      onFocus={(event) => {
        lastFocused.current = event.target;
      }}
      onBlur={(event) => {
        if (event.relatedTarget || event.target.isConnected)
          lastFocused.current = null;
      }}
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.stopPropagation();
          close?.(true);
        }
      }}
    >
      <div className="build-detail-actions">
        <h2 id={title} ref={heading} tabIndex={-1}>
          Build status details
        </h2>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => close?.(true)}
        >
          Close details
        </Button>
      </div>
      <dl className="build-detail-meta">
        <div>
          <dt>Project</dt>
          <dd>{project}</dd>
        </div>
        {selection?.package !== undefined && (
          <div>
            <dt>Package</dt>
            <dd>{selection.package}</dd>
          </div>
        )}
      </dl>
      {diagnostics}
    </section>
  );
}
