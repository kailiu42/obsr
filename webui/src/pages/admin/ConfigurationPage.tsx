import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import {
  configurationOptions,
  configurationPath,
  useSaveConfiguration,
} from "../../api/queries/instance";
import {
  adminAccessDenied,
  AdminPage,
  adminProblemMessage,
  AdminReadError,
} from "./AdminPage";
import {
  type ConfigurationField,
  configurationGroups,
  configurationPatch,
} from "./configurationFields";

export function ConfigurationPage() {
  return (
    <AdminPage title="Site Configuration">
      <ConfigurationSettings />
    </AdminPage>
  );
}

function ConfigurationSettings() {
  const configuration = useQuery(configurationOptions());
  const save = useSaveConfiguration();
  const errorSummary = useRef<HTMLParagraphElement>(null);
  const [unchanged, setUnchanged] = useState(false);
  const original = configuration.data;

  useEffect(() => {
    if (save.error) errorSummary.current?.focus();
  }, [save.error]);

  if (
    configuration.isError &&
    (!original || adminAccessDenied(configuration.error))
  ) {
    return (
      <AdminReadError
        message={`Could not load site configuration. ${adminProblemMessage(configuration.error)}`}
        busy={configuration.isFetching}
        retry={() => void configuration.refetch()}
      />
    );
  }
  if (!original) return <p role="status">Loading site configuration…</p>;

  const busy = save.isPending || configuration.isFetching;
  const canSave = !busy && !configuration.isRefetchError;
  return (
    <>
      <p>
        Changes apply to this instance. Clear an optional setting to unset it.
      </p>
      <form
        action={configurationPath}
        method="post"
        onChange={() => {
          if (save.isError || save.isSuccess) save.reset();
          if (unchanged) setUnchanged(false);
        }}
        onSubmit={(event) => {
          event.preventDefault();
          if (!canSave) return;
          const patch = configurationPatch(
            original,
            new FormData(event.currentTarget),
          );
          if (Object.keys(patch).length === 0) {
            save.reset();
            setUnchanged(true);
            return;
          }
          setUnchanged(false);
          save.mutate(patch);
        }}
      >
        {save.error && (
          <p
            className="alert alert-danger"
            role="alert"
            tabIndex={-1}
            ref={errorSummary}
          >
            Could not save configuration. {adminProblemMessage(save.error)}
          </p>
        )}
        {configuration.isRefetchError && (
          <AdminReadError
            message="Could not load the latest configuration. Try again before making more changes."
            busy={configuration.isFetching}
            retry={() => void configuration.refetch()}
          />
        )}
        <div key={configuration.dataUpdatedAt}>
          {configurationGroups.map(({ title, fields }) => (
            <fieldset className="mb-4" disabled={!canSave} key={title}>
              <legend className="h4 border-bottom pb-2">{title}</legend>
              {fields.map((field) => (
                <Setting key={field.name} field={field} original={original} />
              ))}
            </fieldset>
          ))}
        </div>
        <div className="page-actions align-items-center">
          <button className="btn btn-primary" type="submit" disabled={!canSave}>
            {save.isPending ? "Saving…" : "Save changes"}
          </button>
          <span role="status">
            {save.isSuccess
              ? "Changes saved."
              : unchanged
                ? "No changes to save."
                : null}
          </span>
        </div>
      </form>
      <section className="mt-4" aria-labelledby="identity-policy">
        <h2 className="h4" id="identity-policy">
          Account policy
        </h2>
        <p>
          Registration and password changes are managed by the OIDC identity
          provider, not by OBSR.
        </p>
        <dl>
          <dt>Registration</dt>
          <dd>{original.registration}</dd>
          <dt>Password changes</dt>
          <dd>{original.change_password}</dd>
        </dl>
      </section>
    </>
  );
}

function Setting({
  field,
  original,
}: {
  field: ConfigurationField;
  original: Schema["InstanceConfiguration"];
}) {
  const id = useId();
  const { name, label, kind } = field;
  if (kind === "checkbox") {
    return (
      <div className="form-check mb-2">
        <input
          className="form-check-input"
          type="checkbox"
          id={id}
          name={name}
          defaultChecked={original[name]}
        />
        <label className="form-check-label" htmlFor={id}>
          {label}
        </label>
      </div>
    );
  }

  const help = "help" in field ? field.help : undefined;
  const helpId = `${id}-help`;
  const props = {
    className: "form-control",
    id,
    name,
    "aria-describedby": help ? helpId : undefined,
  };
  return (
    <div className="mb-3">
      <label className="form-label" htmlFor={id}>
        {label}
        {"nullable" in field && field.nullable && (
          <span className="text-body-secondary"> (optional)</span>
        )}
      </label>
      {kind === "schedulers" ? (
        <textarea
          {...props}
          rows={4}
          defaultValue={original[name].join("\n")}
          spellCheck={false}
        />
      ) : kind === "number" ? (
        <input
          {...props}
          type="number"
          min={-2_147_483_648}
          max={2_147_483_647}
          step={1}
          defaultValue={original[name] ?? ""}
        />
      ) : kind === "textarea" ? (
        <textarea {...props} rows={3} defaultValue={original[name] ?? ""} />
      ) : (
        <input {...props} type="text" defaultValue={original[name] ?? ""} />
      )}
      {help && (
        <div className="form-text" id={helpId}>
          {help}
        </div>
      )}
    </div>
  );
}
