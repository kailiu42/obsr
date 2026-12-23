import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState } from "react";
import type { Schema } from "../../api/client";
import { ProblemError } from "../../api/problem";
import { architecturesOptions } from "../../api/queries/create";
import {
  configurationOptions,
  configurationPath,
  useSaveConfiguration,
} from "../../api/queries/instance";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { Checkbox } from "../../components/ui/checkbox";
import { Input } from "../../components/ui/input";
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "../../components/ui/tabs";
import { Textarea } from "../../components/ui/textarea";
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

type ConfigurationGroupId = (typeof configurationGroups)[number]["id"];

type InvalidSetting = {
  control: HTMLInputElement | HTMLTextAreaElement;
  group: string;
  name: ConfigurationField["name"];
  label: string;
  reason: string;
};

function revealTab(scroller: HTMLDivElement | null, tab?: HTMLElement) {
  if (!scroller || !tab) return;
  const viewport = scroller.getBoundingClientRect();
  const { left, right } = tab.getBoundingClientRect();
  if (left < viewport.left)
    scroller.scrollLeft += Math.floor(left - viewport.left);
  else if (right > viewport.right)
    scroller.scrollLeft += Math.ceil(right - viewport.right);
}

export function ConfigurationPage() {
  return (
    <AdminPage title="Site Configuration">
      <ConfigurationSettings />
    </AdminPage>
  );
}

function ConfigurationSettings() {
  const configuration = useQuery(configurationOptions());
  const architectures = useQuery(architecturesOptions());
  const save = useSaveConfiguration();
  const errorSummary = useRef<HTMLParagraphElement>(null);
  const tabScroller = useRef<HTMLDivElement>(null);
  const tabRefs = useRef<Partial<Record<ConfigurationGroupId, HTMLElement>>>(
    {},
  );
  const [groupId, selectGroup] =
    useState<ConfigurationGroupId>("site-identity");
  const [invalid, setInvalid] = useState<InvalidSetting | null>(null);
  const invalidSummaryId = useId();
  const [unchanged, setUnchanged] = useState(false);
  const original = configuration.data;
  const writeDenied =
    save.error instanceof ProblemError &&
    save.error.code !== "csrf_failed" &&
    adminAccessDenied(save.error);

  useEffect(() => {
    if (save.error) errorSummary.current?.focus();
  }, [save.error]);

  useEffect(() => {
    revealTab(tabScroller.current, tabRefs.current[groupId]);
  }, [groupId]);

  useEffect(() => {
    invalid?.control.focus();
  }, [invalid]);

  if (writeDenied) {
    return (
      <p
        className="tw:m-0! tw:text-sm tw:text-status-failed-foreground"
        role="alert"
      >
        {adminProblemMessage(save.error)}
      </p>
    );
  }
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
  if (!original) {
    return (
      <p className="tw:m-0! tw:text-sm tw:text-muted-foreground" role="status">
        Loading site configuration…
      </p>
    );
  }

  const busy = save.isPending || configuration.isFetching;
  const canSave = !busy && !configuration.isRefetchError;
  const edit = save.variables;
  const dirtyGroups =
    save.error instanceof ProblemError && edit
      ? configurationGroups.filter(({ fields }) =>
          fields.some(({ name }) => Object.hasOwn(edit, name)),
        )
      : [];
  const clearFeedback = (name: ConfigurationField["name"]) => {
    if (save.isError || save.isSuccess) save.reset();
    if (unchanged) setUnchanged(false);
    if (invalid?.name === name) setInvalid(null);
  };

  return (
    <form
      action={configurationPath}
      aria-labelledby="instance-settings"
      className="tw:grid tw:min-w-0 tw:max-w-4xl tw:gap-5"
      method="post"
      onInvalidCapture={(event) => {
        // Native validation still blocks submission; we focus the field after
        // opening its panel instead of letting the browser focus a hidden input.
        event.preventDefault();
        const control = event.target;
        if (
          !(
            control instanceof HTMLInputElement ||
            control instanceof HTMLTextAreaElement
          ) ||
          control !==
            event.currentTarget.querySelector(
              "input[name]:invalid, textarea[name]:invalid",
            )
        )
          return;
        for (const group of configurationGroups) {
          const field = group.fields.find(({ name }) => name === control.name);
          if (field) {
            clearFeedback(field.name);
            selectGroup(group.id);
            setInvalid({
              control,
              group: group.label,
              name: field.name,
              label: field.label,
              reason: control.validationMessage,
            });
            break;
          }
        }
      }}
      onSubmit={(event) => {
        event.preventDefault();
        if (!canSave) return;
        setInvalid(null);
        const patch = configurationPatch(
          original,
          new FormData(event.currentTarget),
          architectures.data !== undefined,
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
      <header className="tw:grid tw:gap-1">
        <h2
          className="tw:m-0! tw:text-lg! tw:font-semibold!"
          id="instance-settings"
        >
          Instance settings
        </h2>
        <p className="tw:m-0! tw:text-sm tw:text-muted-foreground">
          Changes apply to this instance. Clear an optional setting to unset it.
        </p>
      </header>
      {invalid && (
        <p
          className="tw:m-0! tw:rounded-lg tw:border tw:border-destructive/30 tw:bg-destructive/5 tw:p-4 tw:text-sm tw:text-status-failed-foreground"
          id={invalidSummaryId}
          role="alert"
        >
          <strong>Review this setting:</strong> {invalid.group}: {invalid.label}
          . {invalid.reason}
        </p>
      )}
      {save.error && (
        <div className="tw:grid tw:gap-3 tw:rounded-lg tw:border tw:border-destructive/30 tw:bg-destructive/5 tw:p-4 tw:text-sm">
          <p
            className="tw:m-0! tw:text-status-failed-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-offset-2 tw:focus-visible:outline-focus"
            role="alert"
            tabIndex={-1}
            ref={errorSummary}
          >
            <strong>Configuration was not saved.</strong>{" "}
            {adminProblemMessage(save.error)}
          </p>
          {dirtyGroups.length > 0 && (
            <div className="tw:flex tw:flex-wrap tw:gap-2">
              {dirtyGroups.map(({ id, label }) => (
                <Button
                  key={id}
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    selectGroup(id);
                    tabRefs.current[id]?.focus();
                  }}
                >
                  Review {label}
                </Button>
              ))}
            </div>
          )}
        </div>
      )}
      {configuration.isRefetchError && (
        <AdminReadError
          message="Could not load the latest configuration. Try again before making more changes."
          busy={configuration.isFetching}
          retry={() => void configuration.refetch()}
        />
      )}
      <Tabs
        className="tw:min-w-0 tw:gap-5"
        value={groupId}
        onValueChange={selectGroup}
      >
        <div
          className="tw:min-w-0 tw:overflow-x-auto tw:scroll-px-1 tw:border-b tw:border-border tw:p-1"
          ref={tabScroller}
        >
          <TabsList aria-label="Configuration sections" variant="line">
            {configurationGroups.map(({ id, label }) => (
              <TabsTrigger
                key={id}
                type="button"
                value={id}
                onFocus={(event) =>
                  revealTab(tabScroller.current, event.currentTarget)
                }
                ref={(tab) => {
                  if (tab) tabRefs.current[id] = tab;
                  else delete tabRefs.current[id];
                }}
              >
                {label}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>
        {configurationGroups.map(({ id, label, title, fields }) => (
          <TabsContent
            className="tw:min-w-0 tw:focus-visible:outline-2 tw:focus-visible:outline-offset-4 tw:focus-visible:outline-focus"
            key={id}
            keepMounted
            value={id}
          >
            {id === "account-policy" ? (
              <AccountPolicy label={label} original={original} />
            ) : (
              <fieldset
                className="tw:min-w-0 tw:rounded-lg tw:border! tw:border-solid! tw:border-border! tw:bg-card tw:px-4! tw:pb-4! tw:sm:px-5!"
                disabled={!canSave}
                key={configuration.dataUpdatedAt}
              >
                <legend className="tw:float-none! tw:mb-2! tw:w-auto! tw:px-2 tw:text-base! tw:font-semibold!">
                  {title ?? label}
                </legend>
                <div className="tw:grid tw:max-w-xl tw:gap-4">
                  {fields.map((field) =>
                    field.kind === "schedulers" ? (
                      <SchedulerSetting
                        key={field.name}
                        field={field}
                        catalog={architectures}
                        selected={original.schedulers}
                        disabled={!canSave}
                        onEdit={() => clearFeedback(field.name)}
                      />
                    ) : (
                      <Setting
                        key={field.name}
                        field={field}
                        original={original}
                        disabled={!canSave}
                        errorId={
                          invalid?.name === field.name
                            ? invalidSummaryId
                            : undefined
                        }
                        onEdit={clearFeedback}
                      />
                    ),
                  )}
                </div>
              </fieldset>
            )}
          </TabsContent>
        ))}
      </Tabs>
      <div className="tw:flex tw:flex-wrap tw:items-center tw:gap-3">
        <Button type="submit" disabled={!canSave}>
          {save.isPending ? "Saving…" : "Save changes"}
        </Button>
        <span role="status" className="tw:text-sm tw:text-muted-foreground">
          {save.isSuccess
            ? "Changes saved."
            : unchanged
              ? "No changes to save."
              : null}
        </span>
      </div>
    </form>
  );
}

function AccountPolicy({
  label,
  original,
}: {
  label: string;
  original: Schema["InstanceConfiguration"];
}) {
  return (
    <Card size="sm" className="tw:bg-muted/40">
      <CardContent>
        <section
          aria-labelledby="identity-policy"
          className="tw:grid tw:gap-4 tw:sm:grid-cols-[minmax(0,1fr)_auto]"
        >
          <div className="tw:grid tw:content-start tw:gap-2">
            <div className="tw:flex tw:flex-wrap tw:items-center tw:gap-2">
              <h2
                className="tw:m-0! tw:text-base! tw:font-semibold!"
                id="identity-policy"
              >
                {label}
              </h2>
              <Badge variant="outline">Read only</Badge>
            </div>
            <p className="tw:m-0! tw:text-sm tw:text-muted-foreground">
              Registration and password changes are managed by the OIDC identity
              provider, not by OBSR.
            </p>
          </div>
          <dl className="tw:m-0! tw:flex tw:flex-wrap tw:gap-x-6 tw:gap-y-2 tw:text-sm">
            <div>
              <dt className="tw:font-medium! tw:text-muted-foreground">
                Registration
              </dt>
              <dd className="tw:m-0!">{original.registration}</dd>
            </div>
            <div>
              <dt className="tw:font-medium! tw:text-muted-foreground">
                Password changes
              </dt>
              <dd className="tw:m-0!">{original.change_password}</dd>
            </div>
          </dl>
        </section>
      </CardContent>
    </Card>
  );
}

function SchedulerSetting({
  field,
  catalog,
  selected,
  disabled,
  onEdit,
}: {
  field: Extract<ConfigurationField, { kind: "schedulers" }>;
  catalog: UseQueryResult<Schema["Architecture"][]>;
  selected: string[];
  disabled: boolean;
  onEdit: () => void;
}) {
  const id = useId();
  const helpId = `${id}-help`;
  const checked = new Set(selected);
  const names = new Set(catalog.data?.map(({ name }) => name));
  for (const name of checked) names.add(name);

  return (
    <fieldset
      aria-describedby={helpId}
      className="tw:m-0! tw:grid tw:min-w-0 tw:gap-2 tw:border-0! tw:p-0!"
    >
      <legend className="tw:float-none! tw:mb-1! tw:w-auto! tw:text-sm tw:font-medium">
        {field.label}
      </legend>
      <p className="tw:m-0! tw:text-xs tw:text-muted-foreground" id={helpId}>
        {field.help}
      </p>
      {!catalog.data &&
        (catalog.isError ? (
          <AdminReadError
            message="Could not load scheduler architectures."
            busy={catalog.isFetching}
            retry={() => void catalog.refetch()}
          />
        ) : (
          <p
            className="tw:m-0! tw:text-sm tw:text-muted-foreground"
            role="status"
          >
            Loading scheduler architectures…
          </p>
        ))}
      {names.size > 0 ? (
        <div className="tw:grid tw:grid-cols-[repeat(auto-fit,minmax(min(100%,8rem),1fr))] tw:gap-x-3">
          {[...names].map((name, index) => {
            const controlId = `${id}-${index}`;
            const labelId = `${controlId}-label`;
            return (
              <label
                className="tw:flex tw:min-h-11 tw:min-w-0 tw:cursor-pointer tw:items-center tw:gap-2.5 tw:text-sm tw:has-aria-disabled:cursor-not-allowed tw:[@media(pointer:coarse)]:min-h-12"
                htmlFor={controlId}
                key={name}
              >
                <Checkbox
                  className="tw:border-muted-foreground"
                  id={controlId}
                  name={field.name}
                  value={name}
                  aria-labelledby={labelId}
                  defaultChecked={checked.has(name)}
                  disabled={disabled || !catalog.data}
                  onCheckedChange={onEdit}
                />
                <span className="tw:wrap-anywhere" id={labelId} translate="no">
                  {name}
                </span>
              </label>
            );
          })}
        </div>
      ) : (
        catalog.data && (
          <p className="tw:m-0! tw:text-sm tw:text-muted-foreground">
            No scheduler architectures are available.
          </p>
        )
      )}
    </fieldset>
  );
}

function Setting({
  field,
  original,
  disabled,
  errorId,
  onEdit,
}: {
  field: Exclude<ConfigurationField, { kind: "schedulers" }>;
  original: Schema["InstanceConfiguration"];
  disabled: boolean;
  errorId: string | undefined;
  onEdit: (name: ConfigurationField["name"]) => void;
}) {
  const id = useId();
  const { name, label, kind } = field;
  if (kind === "checkbox") {
    const labelId = `${id}-label`;
    return (
      <div className="tw:flex tw:min-h-8 tw:items-center tw:gap-2.5">
        <Checkbox
          id={id}
          name={name}
          aria-labelledby={labelId}
          defaultChecked={original[name]}
          disabled={disabled}
          onCheckedChange={() => onEdit(name)}
        />
        <label
          className="tw:cursor-pointer tw:py-1 tw:text-sm tw:font-medium"
          htmlFor={id}
          id={labelId}
        >
          {label}
        </label>
      </div>
    );
  }

  const help = "help" in field ? field.help : undefined;
  const helpId = `${id}-help`;
  const props = {
    id,
    name,
    "aria-describedby": help
      ? errorId
        ? `${helpId} ${errorId}`
        : helpId
      : errorId,
    "aria-invalid": errorId ? true : undefined,
    onChange: () => onEdit(name),
  };
  return (
    <div className="tw:grid tw:gap-1.5">
      <label className="tw:text-sm tw:font-medium" htmlFor={id}>
        {label}
        {"nullable" in field && field.nullable && (
          <span className="tw:font-normal tw:text-muted-foreground">
            {" "}
            (optional)
          </span>
        )}
      </label>
      {kind === "number" ? (
        <Input
          {...props}
          type="number"
          min={-2_147_483_648}
          max={2_147_483_647}
          step={1}
          defaultValue={original[name] ?? ""}
        />
      ) : kind === "textarea" ? (
        <Textarea {...props} defaultValue={original[name] ?? ""} />
      ) : (
        <Input {...props} type="text" defaultValue={original[name] ?? ""} />
      )}
      {help && (
        <div className="tw:text-xs tw:text-muted-foreground" id={helpId}>
          {help}
        </div>
      )}
    </div>
  );
}
