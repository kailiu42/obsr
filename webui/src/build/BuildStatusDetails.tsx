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
import { Pagination } from "../components/Pagination";
import { Button } from "../components/ui/button";
import { pageSizes } from "../pagination/pageSizePreference";
import { useClientPagination } from "../pagination/usePagination";
import { diagnosticGroups, groupDiagnostics } from "./diagnostics";
import { buildDiagnostic, getBuildStatus } from "./status";

type TargetKey = Pick<Schema["TargetEvent"], "repository" | "arch">;
export type StatusSelection =
  | (TargetKey & { package?: string })
  | {
      package: string;
      repository?: never;
      arch?: never;
    };

type ActiveDetails = {
  rowKey: string;
  selection: StatusSelection;
  takeFocus: () => boolean;
};

type DetailsContextValue = {
  active: ActiveDetails | null;
  diagnostics: Diagnostic[];
  toggle: (
    rowKey: string,
    selection: StatusSelection,
    trigger: HTMLElement,
  ) => void;
  close: (restoreFocus: boolean) => void;
  invalidate: (rowKey: string) => void;
  panelId: (rowKey: string) => string;
  project: string;
};
const DetailsContext = createContext<DetailsContextValue | null>(null);

export function packageDetailsKey(pkg: string) {
  return JSON.stringify(["package", pkg]);
}

export function targetDetailsKey({ repository, arch }: TargetKey) {
  return JSON.stringify(["target", repository, arch]);
}

function sameSelection(a: StatusSelection, b: StatusSelection) {
  return (
    a.package === b.package &&
    a.repository === b.repository &&
    a.arch === b.arch
  );
}

export function useBuildDetailsTrigger(
  rowKey: string,
  selection: StatusSelection,
) {
  const context = use(DetailsContext);
  if (!context)
    throw new Error("Build status trigger must be inside its details scope");
  const inActiveRow = context.active?.rowKey === rowKey;
  const expanded =
    inActiveRow && sameSelection(context.active!.selection, selection);
  return {
    expanded,
    controls: inActiveRow ? context.panelId(rowKey) : undefined,
    toggle: (trigger: HTMLElement) =>
      context.toggle(rowKey, selection, trigger),
    close: () => context.close(true),
  };
}

export function useActiveBuildDetailsRow() {
  return use(DetailsContext)?.active?.rowKey ?? null;
}

export function useActiveBuildDetailsSelection() {
  return use(DetailsContext)?.active?.selection ?? null;
}

export function useValidateBuildDetailsRow(
  isVisible: (key: string) => boolean,
  ownsRow: (key: string) => boolean,
) {
  const context = use(DetailsContext);
  useLayoutEffect(() => {
    const key = context?.active?.rowKey;
    if (key && ownsRow(key) && !isVisible(key)) context.invalidate(key);
  }, [context, isVisible, ownsRow]);
}

export function useInlineBuildDetails(rowKey: string) {
  const context = use(DetailsContext);
  if (!context || context.active?.rowKey !== rowKey) return null;
  return {
    id: context.panelId(rowKey),
    active: context.active,
    diagnostics: context.diagnostics,
    project: context.project,
    close: context.close,
  };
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
  const [active, setActive] = useState<ActiveDetails | null>(null);
  const trigger = useRef<HTMLElement>(null);
  const fallback = useRef<HTMLDivElement>(null);
  const id = useId();
  const panelId = useCallback(
    (key: string) => `${id}-${encodeURIComponent(key)}`,
    [id],
  );
  const close = useCallback((restoreFocus: boolean) => {
    setActive(null);
    if (restoreFocus) {
      (trigger.current?.isConnected
        ? trigger.current
        : fallback.current
      )?.focus({ preventScroll: true });
    }
    trigger.current = null;
  }, []);
  const invalidate = useCallback(
    (rowKey: string) => {
      const focused = document.activeElement;
      close(
        focused === document.body ||
          document.getElementById(panelId(rowKey))?.contains(focused) === true,
      );
    },
    [close, panelId],
  );
  const toggle = useCallback<DetailsContextValue["toggle"]>(
    (rowKey, selection, element) => {
      if (
        active?.rowKey === rowKey &&
        sameSelection(active.selection, selection)
      ) {
        close(true);
      } else {
        trigger.current = element;
        let focusPending = true;
        setActive({
          rowKey,
          selection,
          takeFocus: () => {
            const pending = focusPending;
            focusPending = false;
            return pending;
          },
        });
      }
    },
    [active, close],
  );
  const diagnostics = useMemo(
    () => collectDiagnostics(active?.selection, targets, rows),
    [active, targets, rows],
  );
  useLayoutEffect(() => {
    if (active && !diagnostics.length) invalidate(active.rowKey);
  }, [active, diagnostics, invalidate]);
  const value = useMemo(
    () => ({
      close,
      invalidate,
      active: diagnostics.length ? active : null,
      diagnostics,
      project,
      toggle,
      panelId,
    }),
    [active, close, diagnostics, invalidate, project, toggle, panelId],
  );
  return (
    <DetailsContext value={value}>
      <div ref={fallback} tabIndex={-1} className="build-details-scope">
        {children}
      </div>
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
            <DiagnosticGroup
              key={index}
              id={`${id}-${index}`}
              label={diagnosticGroups[index]!}
              items={items}
            />
          ),
      )}
      <h4>Original details</h4>
      <pre>{details}</pre>
      <CopyDetails key={details} text={details} label="Copy original details" />
    </article>
  );
}

function DiagnosticGroup({
  id,
  label,
  items,
}: {
  id: string;
  label: string;
  items: string[];
}) {
  const {
    items: visible,
    page,
    pageSize,
    pagination,
  } = useClientPagination(items);
  return (
    <div>
      <h4 id={id} tabIndex={-1}>
        {label}
      </h4>
      <ul>
        {visible.map((item, index) => (
          <li key={(page - 1) * pageSize + index}>
            <span>{item}</span>{" "}
            <CopyDetails
              key={item}
              text={item}
              label={`Copy item ${(page - 1) * pageSize + index + 1}`}
            />
          </li>
        ))}
      </ul>
      {items.length > pageSizes[0] && (
        <Pagination {...pagination} label={label} />
      )}
    </div>
  );
}

type Diagnostic = Pick<
  Parameters<typeof StatusDiagnostic>[0],
  "target" | "code" | "details"
>;

function collectDiagnostics(
  selection: StatusSelection | undefined,
  targets: readonly Schema["TargetEvent"][] | undefined,
  rows: readonly Schema["ResultRow"][] | undefined,
) {
  const row =
    selection?.package === undefined
      ? undefined
      : rows?.find((row) => row.package === selection.package);
  const diagnostics: Diagnostic[] = [];
  if (selection && targets) {
    for (const [column, target] of targets.entries()) {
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
      if (code && details && buildDiagnostic(code, details)) {
        diagnostics.push({ target, code, details });
      }
    }
  }
  return diagnostics;
}

export function BuildStatusDetails({
  id,
  active,
  diagnostics,
  project,
  close,
  children,
}: NonNullable<ReturnType<typeof useInlineBuildDetails>> & {
  children: (diagnostics: ReactNode) => ReactNode;
}) {
  const { selection } = active;
  const { items, pagination } = useClientPagination(
    diagnostics,
    JSON.stringify(selection),
  );
  const heading = useRef<HTMLHeadingElement>(null);
  const title = useId();
  useLayoutEffect(() => {
    if (active.takeFocus()) {
      heading.current?.focus({ preventScroll: true });
    }
  }, [active]);
  return (
    <section
      id={id}
      aria-labelledby={title}
      className="core-panel build-details"
      onKeyDown={(event) => {
        if (event.key === "Escape") {
          event.stopPropagation();
          close(true);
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
          onClick={() => close(true)}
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
      {children(
        items.map((diagnostic) => (
          <StatusDiagnostic
            key={targetDetailsKey(diagnostic.target)}
            {...diagnostic}
            project={project}
            pkg={selection.package}
          />
        )),
      )}
      {diagnostics.length > pageSizes[0] && (
        <Pagination {...pagination} label="Build diagnostics" />
      )}
    </section>
  );
}
