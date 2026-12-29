import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState } from "react";
import { sessionOptions, type Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import {
  sccPolicyOptions,
  type SccPolicy,
  useSaveSccPolicy,
} from "../../api/queries/sccPolicy";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";

type Props = {
  project: string;
  canEdit: boolean;
  repositories: Schema["ProjectRepository"][];
};
type Options = Schema["SccPolicyOptions"];
type ListKey =
  "internal_edges" | "downstream_edges" | "required_local_producers";
type Seed = Schema["SccPolicySeed"];
type Edge = Schema["SccPolicyEdge"];
type Draft = Omit<Options, "max_waves"> & { max_waves?: string };
type Scalar = Exclude<keyof Draft, ListKey | "max_waves">;

// Only used to preview an override being removed; all loaded values come
// from the server. Save still omits the field and adopts its returned value.
const inherited: Schema["EffectiveSccPolicy"] = {
  mode: "legacy",
  max_waves: 2,
  on_limit: "held",
  equivalence: "meta",
  scope: "internal",
  internal_edges: [],
  downstream_edges: [],
  required_local_producers: [],
};

const scalarFields = [
  ["mode", "Mode", ["legacy", "observe", "bounded"]],
  ["on_limit", "On limit", ["held", "discard"]],
  ["equivalence", "Equivalence", ["meta", "rpm-interface-v1"]],
  ["scope", "Scope", ["internal", "internal-and-downstream"]],
] as const;
const listFields = [
  ["internal_edges", "Internal edges"],
  ["downstream_edges", "Downstream edges"],
  ["required_local_producers", "Required local producers"],
] as const;
const selectClass =
  "tw:w-full tw:rounded-md tw:border tw:border-input tw:bg-background tw:p-2 tw:text-sm";
const groupClass = "tw:space-y-3 tw:rounded-md tw:border tw:p-4";
const muted = "tw:text-sm tw:text-muted-foreground";
const waveRange =
  "Enter a whole number from 1 to 16, including the initial wave.";
const packageName =
  /^(?!0(?::|$))[a-zA-Z0-9][\w.+-]*(?::[a-zA-Z0-9+-][\w.+-]*)?$/;

function source(explicit: boolean) {
  return explicit ? "Explicit" : "Default";
}

function status(error: unknown) {
  return error instanceof ProblemError ? error.status : undefined;
}

function problemText(error: unknown) {
  switch (status(error)) {
    case 400:
    case 413:
      return error instanceof ProblemError
        ? `Check the policy settings and try again. ${error.detail ?? error.message}`
        : "Check the policy settings and try again.";
    case 401:
      return "Sign in again to access this policy.";
    case 403:
      return "The server denied access. Check your project permissions or sign in again.";
    case 404:
      return "Project policy not found.";
    case 409:
      return "The server capability required by this policy is not ready. Your draft has not been saved.";
    case 412:
    case 428:
      return "The policy version is no longer current. Reload the policy to continue; reloading discards your draft.";
    case 503:
      return "The policy service is unavailable. Try reading it again.";
    default:
      return error instanceof Error
        ? error.message
        : "Could not access the policy.";
  }
}

function rowError(
  row: Seed | Edge,
  index: number,
  rows: (Seed | Edge)[],
  targets: string[],
) {
  if (!targets.includes(row.target))
    return "Select a build target in this project.";
  if (!packageName.test(row.producer)) return "Enter an exact producer name.";
  if ("binary" in row) {
    if (!/^[A-Za-z0-9._+-]+$/.test(row.binary))
      return "Enter an exact RPM header name.";
    if (!packageName.test(row.consumer)) return "Enter an exact consumer name.";
  }
  if (
    rows
      .slice(0, index)
      .some(
        (other) =>
          other.target === row.target &&
          other.producer === row.producer &&
          (!("binary" in row) ||
            ("binary" in other &&
              other.binary === row.binary &&
              other.consumer === row.consumer)),
      )
  )
    return "Remove the duplicate row.";
}

function PolicyList({
  label,
  rows,
  explicit,
  edge,
  editable,
  targets,
  validate,
  scopeError,
  change,
}: {
  label: string;
  rows: (Seed | Edge)[];
  explicit: boolean;
  edge: boolean;
  editable: boolean;
  targets: string[];
  validate: boolean;
  scopeError: boolean;
  change: (rows: (Seed | Edge)[] | undefined) => void;
}) {
  const id = useId();
  const group = useRef<HTMLFieldSetElement>(null);
  const focus = useRef<number | null>(null);
  useEffect(() => {
    if (focus.current === null) return;
    const target = group.current?.querySelector<HTMLElement>(
      `[data-row-target="${focus.current}"]`,
    );
    (
      target ?? group.current?.querySelector<HTMLElement>("[data-add-row]")
    )?.focus();
    focus.current = null;
  }, [rows]);
  return (
    <fieldset ref={group} className={groupClass}>
      <legend className="tw:px-1 tw:font-medium">{label}</legend>
      <p className={muted}>
        {source(explicit)}
        {rows.length === 0 && " · No entries"}
      </p>
      {rows.map((row, index) => {
        const error = validate
          ? rowError(row, index, rows, targets)
          : undefined;
        const errorId = `${id}-${index}-error`;
        const update = (field: keyof Edge, value: string) =>
          change(
            rows.map((entry, i) =>
              i === index ? { ...entry, [field]: value } : entry,
            ),
          );
        return (
          <fieldset
            key={index}
            className={groupClass}
            aria-describedby={error ? errorId : undefined}
          >
            <legend className="tw:px-1 tw:text-sm">Entry {index + 1}</legend>
            <div className="tw:grid tw:gap-3 tw:sm:grid-cols-2">
              <div className="tw:grid tw:gap-1 tw:text-sm">
                <label htmlFor={`${id}-${index}-target`}>Target</label>
                <select
                  id={`${id}-${index}-target`}
                  className={selectClass}
                  data-row-target={index}
                  value={row.target}
                  disabled={!editable}
                  onChange={(event) => update("target", event.target.value)}
                >
                  <option value="">Select a target</option>
                  {row.target && !targets.includes(row.target) && (
                    <option value={row.target} disabled>
                      {row.target} (unavailable)
                    </option>
                  )}
                  {targets.map((target) => (
                    <option key={target}>{target}</option>
                  ))}
                </select>
              </div>
              {(
                [
                  ["producer", "Producer"],
                  ...(edge
                    ? ([
                        ["binary", "Binary"],
                        ["consumer", "Consumer"],
                      ] as const)
                    : []),
                ] as const
              ).map(([field, caption]) => (
                <label key={field} className="tw:grid tw:gap-1 tw:text-sm">
                  {caption}
                  <Input
                    value={(row as Edge)[field] ?? ""}
                    readOnly={!editable}
                    onChange={(event) => update(field, event.target.value)}
                  />
                </label>
              ))}
            </div>
            {error && (
              <p id={errorId} className="tw:text-sm tw:text-destructive">
                {error}
              </p>
            )}
            {editable && (
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  focus.current = Math.max(0, Math.min(index, rows.length - 2));
                  change(rows.filter((_, i) => i !== index));
                }}
              >
                Remove row
              </Button>
            )}
          </fieldset>
        );
      })}
      {scopeError && (
        <p className="tw:text-sm tw:text-destructive">
          Downstream edges require internal-and-downstream scope.
        </p>
      )}
      {editable && (
        <div className="tw:flex tw:flex-wrap tw:gap-2">
          <Button
            type="button"
            variant="outline"
            data-add-row
            disabled={!targets.length}
            onClick={() => {
              focus.current = rows.length;
              const seed = { target: "", producer: "" };
              change([
                ...rows,
                edge ? { ...seed, binary: "", consumer: "" } : seed,
              ]);
            }}
          >
            Add row
          </Button>
          <Button type="button" variant="outline" onClick={() => change([])}>
            Set empty list
          </Button>
          {explicit && (
            <Button
              type="button"
              variant="outline"
              onClick={() => change(undefined)}
            >
              Use default
            </Button>
          )}
        </div>
      )}
    </fieldset>
  );
}

export function SccPolicySettings(props: Props) {
  const session = useQuery(sessionOptions);
  const heading = useId();
  const login = session.data?.user?.login ?? null;
  return (
    <section aria-labelledby={heading} className={groupClass}>
      <h2 id={heading} className="tw:text-lg tw:font-semibold">
        SCC convergence policy
      </h2>
      {!session.isPending && (
        <PolicyEditor
          {...props}
          login={login}
          heading={heading}
          key={JSON.stringify([props.project, login])}
        />
      )}
    </section>
  );
}

function PolicyEditor({
  project,
  login,
  canEdit,
  repositories,
  heading,
}: Props & { login: string | null; heading: string }) {
  const query = useQuery(sccPolicyOptions(project, login));
  const save = useSaveSccPolicy(project, login);
  const [draft, setDraft] = useState<{ baseline: SccPolicy; values: Draft }>();
  const [attempted, setAttempted] = useState(false);
  const busy = useRef(false);
  const feedback = useRef<HTMLParagraphElement>(null);
  const waveErrorId = useId();
  useEffect(() => {
    if (attempted) feedback.current?.focus();
  }, [attempted]);
  const blocked = [401, 403, 404, 412, 428].includes(status(save.error) ?? 0);
  const doc = draft?.baseline ?? query.data;
  const reload = async () => {
    if (
      draft &&
      !window.confirm("Reload policy and discard your unsaved changes?")
    )
      return;
    if ((await query.refetch()).isSuccess) {
      setDraft(undefined);
      setAttempted(false);
      save.reset();
    }
  };
  const reloadButton = (
    <Button
      type="button"
      variant="outline"
      disabled={query.isFetching || save.isPending}
      onClick={() => void reload()}
    >
      Reload policy
    </Button>
  );
  if (query.isPending) return <p role="status">Loading SCC policy…</p>;
  if (
    !doc ||
    [401, 403, 404].includes(status(query.error) ?? 0) ||
    status(save.error) === 404
  )
    return (
      <>
        <p role="alert">{problemText(query.error ?? save.error)}</p>
        {reloadButton}
      </>
    );

  const { max_waves, ...explicit } = doc.explicit;
  const values: Draft = draft?.values ?? {
    ...explicit,
    max_waves: max_waves == null ? undefined : String(max_waves),
  };
  const fallback = <K extends keyof Schema["EffectiveSccPolicy"]>(field: K) =>
    doc.explicit[field] == null ? doc.effective[field] : inherited[field];
  const editable = Boolean(
    login && canEdit && doc.etag && !blocked && !query.isError,
  );
  const targets = repositories.flatMap(({ name, archs }) =>
    archs.map((arch) => `${project}/${name}/${arch}`),
  );
  const list = (field: ListKey) => values[field] ?? fallback(field);
  const wave =
    values.max_waves === undefined ? undefined : Number(values.max_waves);
  const waveError =
    wave !== undefined && (!Number.isInteger(wave) || wave < 1 || wave > 16);
  const scopeError =
    list("downstream_edges").length > 0 &&
    (values.scope ?? fallback("scope")) !== "internal-and-downstream";
  const isInvalid = () =>
    waveError ||
    scopeError ||
    listFields.some(([field]) => {
      const rows = list(field);
      return rows.some((row, i) => rowError(row, i, rows, targets));
    });
  const change = (next: Partial<Draft>) => {
    setDraft({ baseline: doc, values: { ...values, ...next } });
    if (save.isSuccess || save.isError) save.reset();
  };
  const submit = async (reset: boolean) => {
    if (!editable || busy.current || !doc.etag) return;
    if (reset) {
      if (!window.confirm("Restore all SCC settings to server defaults?"))
        return;
    } else if (isInvalid()) {
      setAttempted(true);
      feedback.current?.focus();
      return;
    }
    busy.current = true;
    try {
      await save.mutateAsync({
        body: reset ? {} : { ...values, max_waves: wave },
        etag: doc.etag,
      });
      setDraft(undefined);
      setAttempted(false);
    } catch {
      // React Query exposes the response error without discarding the draft.
    } finally {
      busy.current = false;
    }
  };
  const renderScalar = <K extends Scalar>(
    field: K,
    label: string,
    choices: readonly NonNullable<Options[K]>[],
  ) => (
    <div key={field} className="tw:space-y-1">
      <div className="tw:grid tw:gap-1 tw:text-sm">
        <label htmlFor={`${heading}-${field}`}>{label}</label>
        <select
          id={`${heading}-${field}`}
          className={selectClass}
          disabled={!editable}
          value={values[field] ?? fallback(field)}
          onChange={(event) =>
            change({ [field]: event.target.value } as Pick<Draft, K>)
          }
        >
          {choices.map((choice) => (
            <option key={choice}>{choice}</option>
          ))}
        </select>
      </div>
      <p className={muted}>{source(values[field] != null)}</p>
      {editable && (
        <Button
          type="button"
          variant="outline"
          onClick={() =>
            change({
              [field]: values[field] == null ? fallback(field) : undefined,
            } as Pick<Draft, K>)
          }
        >
          {values[field] == null ? "Use explicit value" : "Use default"}
        </Button>
      )}
    </div>
  );
  return (
    <form
      aria-labelledby={heading}
      className="tw:space-y-4"
      noValidate
      onSubmit={(event) => {
        event.preventDefault();
        void submit(false);
      }}
    >
      <p className={muted}>
        Revision {doc.revision} · Effective revision {doc.effective_revision}
      </p>
      {!login || !canEdit ? (
        <p className={muted}>Read-only policy.</p>
      ) : (
        !doc.etag && (
          <p role="alert">
            Missing strong policy version. Reload before editing.
          </p>
        )
      )}
      {(query.error || save.error) && (
        <p role="alert">{problemText(query.error ?? save.error)}</p>
      )}
      {save.isSuccess && <p role="status">SCC policy saved.</p>}
      <p
        ref={feedback}
        tabIndex={-1}
        role="alert"
        className="tw:text-sm tw:text-destructive"
        hidden={!attempted || !isInvalid()}
      >
        Correct the highlighted policy settings before saving.
      </p>
      <fieldset className="tw:space-y-4" disabled={save.isPending}>
        <legend className="tw:sr-only">Policy settings</legend>
        <div className="tw:grid tw:gap-4 tw:sm:grid-cols-2">
          {renderScalar(...scalarFields[0])}
          <div className="tw:space-y-1">
            <label className="tw:grid tw:gap-1 tw:text-sm">
              Maximum waves
              <Input
                type="number"
                min={1}
                max={16}
                step={1}
                required
                readOnly={!editable}
                aria-invalid={attempted && waveError}
                aria-describedby={
                  attempted && waveError ? waveErrorId : undefined
                }
                value={values.max_waves ?? fallback("max_waves")}
                onChange={(event) => change({ max_waves: event.target.value })}
              />
            </label>
            <p className={muted}>
              {source(values.max_waves !== undefined)} · Includes the initial
              wave.
            </p>
            {attempted && waveError && (
              <p id={waveErrorId} className="tw:text-sm tw:text-destructive">
                {waveRange}
              </p>
            )}
            {editable && (
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  change({
                    max_waves:
                      values.max_waves === undefined
                        ? String(fallback("max_waves"))
                        : undefined,
                  })
                }
              >
                {values.max_waves === undefined
                  ? "Use explicit value"
                  : "Use default"}
              </Button>
            )}
          </div>
          {renderScalar(...scalarFields[1])}
          {renderScalar(...scalarFields[2])}
          {renderScalar(...scalarFields[3])}
        </div>
        <p className={muted}>
          At the wave limit, held keeps candidates for diagnosis and discard
          releases them. Both stop cyclic feedback and preserve the prior stable
          view without promoting candidates.
        </p>
        <p className={muted}>
          Scope limits where interface equivalence may apply; it does not
          authorize any edge on its own.
        </p>
        {listFields.map(([field, label]) => (
          <PolicyList
            key={field}
            label={label}
            rows={list(field)}
            explicit={values[field] != null}
            edge={field !== "required_local_producers"}
            editable={editable}
            targets={targets}
            validate={attempted}
            scopeError={attempted && scopeError && field === "downstream_edges"}
            change={(rows) => change({ [field]: rows })}
          />
        ))}
        {login && canEdit && (
          <div className="tw:flex tw:flex-wrap tw:gap-2">
            <Button type="submit" disabled={!editable || !draft}>
              Save SCC policy
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={!editable}
              onClick={() => void submit(true)}
            >
              Restore defaults
            </Button>
          </div>
        )}
      </fieldset>
      {(blocked || query.isError || !doc.etag || status(save.error) === 503) &&
        reloadButton}
    </form>
  );
}
