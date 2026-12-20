import { useQuery } from "@tanstack/react-query";
import { useParams } from "@tanstack/react-router";
import { useId, useRef, useState, type FormEvent } from "react";
import {
  queryClient,
  sessionExpiredOptions,
  sessionOptions,
  type Schema,
} from "../../api/client";
import { downloadBlob } from "../../api/download";
import { problemMessage } from "../../api/problemMessage";
import { projectKeyOptions, useChangeProjectKey } from "../../api/queries/keys";
import { useSession, useSessionExpired } from "../../auth";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "../../components/ui/alert-dialog";
import { Button } from "../../components/ui/button";
import {
  Card,
  CardContent,
  CardFooter,
  CardHeader,
  CardTitle,
} from "../../components/ui/card";
import { Input } from "../../components/ui/input";

type KeyOperation = keyof Schema["KeyPermissions"];
type PublicKey = Schema["PublicProjectKey"];
type KeyResponse = Schema["ProjectKeyResponse"];
type KeyAction = KeyOperation | "replace";
type KeyIdentity = Pick<PublicKey, "source" | "source_project" | "fingerprint">;
type Confirmation = {
  action: KeyAction;
  key: KeyIdentity | null;
  login: string;
  open: boolean;
  stale: boolean;
};

const actions = ["create", "replace", "extend", "delete"] as const;
const confirmation = {
  create: {
    operation: "create",
    label: "Generate signing key",
    description:
      "Create a key for this project. Anyone verifying future builds will need the new public key.",
  },
  replace: {
    operation: "create",
    label: "Replace signing key",
    description:
      "This will replace the signing key owned by this project. Anyone verifying future builds will need the new public key.",
  },
  extend: {
    operation: "extend",
    label: "Extend signing key",
    description:
      "Change when this project’s signing key expires without replacing it.",
  },
  delete: {
    operation: "delete",
    label: "Delete signing key",
    description:
      "This retires the project’s own key. Future builds will use a fallback key if one is available.",
  },
} as const satisfies Record<
  KeyAction,
  { operation: KeyOperation; label: string; description: string }
>;

const success: Record<KeyAction, string> = {
  create: "Signing key generated.",
  replace: "Signing key replaced.",
  extend: "Signing key extended.",
  delete: "Signing key deleted.",
};

const expirationFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

function matchesConfirmation(
  dialog: Confirmation,
  data: KeyResponse | undefined,
  login: string | undefined,
) {
  const key = data?.key;
  const confirmed = dialog.key;
  return (
    login === dialog.login &&
    data?.permissions[confirmation[dialog.action].operation] === true &&
    key?.source === confirmed?.source &&
    key?.source_project === confirmed?.source_project &&
    key?.fingerprint === confirmed?.fingerprint
  );
}

function KeyDetails({ publicKey }: { publicKey: PublicKey }) {
  const { source, source_project, fingerprint, algorithm, expires_at } =
    publicKey;
  const expiration = expires_at === null ? null : new Date(expires_at * 1000);
  return (
    <dl className="tw:m-0 tw:grid tw:gap-x-6 tw:gap-y-1 tw:sm:grid-cols-[8rem_minmax(0,1fr)] tw:sm:gap-y-3 tw:[&>dd]:m-0 tw:[&>dd:not(:last-child)]:mb-2 tw:sm:[&>dd:not(:last-child)]:mb-0 tw:[&>dt]:font-medium tw:[&>dt]:text-muted-foreground">
      <dt>Source</dt>
      <dd className="tw:[overflow-wrap:anywhere]">
        {source === "project"
          ? "This project’s own key"
          : source === "ancestor"
            ? `Inherited from ${source_project}`
            : "Global fallback key"}
      </dd>
      <dt>Fingerprint</dt>
      <dd>
        <code className="tw:font-mono tw:text-inherit tw:[overflow-wrap:anywhere]">
          {fingerprint}
        </code>
      </dd>
      <dt>Algorithm</dt>
      <dd>{algorithm}</dd>
      <dt>Expires</dt>
      <dd>
        {expiration ? (
          <time dateTime={expiration.toISOString()}>
            {expirationFormat.format(expiration)}
          </time>
        ) : (
          "Never expires"
        )}
      </dd>
    </dl>
  );
}

export function ProjectKeyPage() {
  const { project } = useParams({ from: "/project/key/$project" });
  return <ProjectKey key={project} project={project} />;
}

function ProjectKey({ project }: { project: string }) {
  const source = useQuery(projectKeyOptions(project));
  const session = useSession();
  const expired = useSessionExpired();
  const change = useChangeProjectKey(project);
  const [dialog, setDialog] = useState<Confirmation | null>(null);
  const [checking, setChecking] = useState(false);
  const [completed, setCompleted] = useState<KeyAction | null>(null);
  const id = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const invoker = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const duration = useRef<HTMLInputElement>(null);
  const submission = useRef<{ updating: boolean } | null>(null);
  const publicKey = source.data?.key;
  const hasOwnKey = publicKey?.source === "project";
  const login =
    !expired && !session.isError ? session.data?.user?.login : undefined;
  const permissions =
    login && source.isSuccess ? source.data.permissions : undefined;
  const refreshing = source.fetchStatus !== "idle";
  const writesBlocked = refreshing || checking || change.isPending;
  const dialogMatches =
    dialog !== null && matchesConfirmation(dialog, source.data, login);
  if (
    dialog?.open &&
    !dialog.stale &&
    !writesBlocked &&
    source.isSuccess &&
    !dialogMatches
  ) {
    setDialog({ ...dialog, stale: true });
  }
  const canConfirm =
    !writesBlocked &&
    source.isSuccess &&
    dialog?.open &&
    !dialog.stale &&
    dialogMatches;
  const showManagement =
    permissions?.create ||
    (hasOwnKey && (permissions?.extend || permissions?.delete));
  const dialogError = change.error
    ? problemMessage(change.error)
    : source.isError
      ? `Could not check the current signing key. ${problemMessage(source.error)}`
      : dialog?.stale
        ? "The signing key or your permissions have changed. Cancel and review the current key before trying again."
        : null;

  function open(action: KeyAction, button: HTMLButtonElement) {
    if (
      writesBlocked ||
      !login ||
      !source.isSuccess ||
      !permissions?.[confirmation[action].operation]
    )
      return;
    const key = source.data.key;
    change.reset();
    setCompleted(null);
    invoker.current = button;
    setDialog({
      action,
      key: key && {
        source: key.source,
        source_project: key.source_project,
        fingerprint: key.fingerprint,
      },
      login,
      open: true,
      stale: false,
    });
  }

  function close() {
    submission.current = null;
    setChecking(false);
    setDialog((current) => current && { ...current, open: false });
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!dialog || !canConfirm || submission.current) return;
    const { operation } = confirmation[dialog.action];
    const days = duration.current?.valueAsNumber;
    const attempt = { updating: false };
    submission.current = attempt;
    setChecking(true);
    change.reset();

    // The write API does not take an expected fingerprint. Check again before
    // sending a write, and do not apply an old confirmation to a different key.
    const latest = await source.refetch();
    if (submission.current !== attempt || !heading.current) return;
    setChecking(false);
    if (!latest.isSuccess || latest.fetchStatus !== "idle") {
      submission.current = null;
      return;
    }
    const currentSession = queryClient.getQueryState(sessionOptions.queryKey);
    const currentLogin =
      currentSession?.status === "success" &&
      !queryClient.getQueryData(sessionExpiredOptions.queryKey)
        ? currentSession.data?.user?.login
        : undefined;
    if (!matchesConfirmation(dialog, latest.data, currentLogin)) {
      submission.current = null;
      setDialog({ ...dialog, stale: true });
      return;
    }

    attempt.updating = true;
    change.mutate(
      operation === "extend" && days !== undefined && !Number.isNaN(days)
        ? { action: operation, days }
        : { action: operation },
      {
        onSuccess() {
          close();
          setCompleted(dialog.action);
        },
        onSettled() {
          submission.current = null;
        },
      },
    );
  }

  return (
    <div className="tw:flex tw:min-w-0 tw:max-w-3xl tw:flex-col tw:gap-5 tw:text-foreground">
      <header className="tw:space-y-1">
        <h2
          className="tw:m-0 tw:text-xl tw:font-semibold"
          ref={heading}
          tabIndex={-1}
        >
          Signing Key
        </h2>
        <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
          View the public key used to verify builds from this project.
        </p>
      </header>
      <p
        role="status"
        className={
          completed
            ? "tw:m-0 tw:rounded-md tw:border tw:border-border tw:bg-muted tw:px-3 tw:py-2 tw:text-sm"
            : "tw:sr-only"
        }
      >
        {completed && success[completed]}
      </p>
      <Card>
        <CardHeader>
          <CardTitle>
            <h3 className="tw:m-0 tw:text-base tw:font-semibold">Public key</h3>
          </CardTitle>
        </CardHeader>
        <CardContent>
          {source.isPending ? (
            <p className="tw:m-0 tw:text-muted-foreground">
              Loading signing key…
            </p>
          ) : source.isError ? (
            <>
              <p
                role="alert"
                className="tw:m-0 tw:text-status-failed-foreground"
              >
                Could not load the signing key. {problemMessage(source.error)}
              </p>
              <Button
                className="tw:self-start"
                type="button"
                variant="outline"
                disabled={refreshing}
                onClick={() => void source.refetch()}
              >
                Retry loading signing key
              </Button>
            </>
          ) : publicKey ? (
            <KeyDetails publicKey={publicKey} />
          ) : (
            <p className="tw:m-0 tw:text-muted-foreground">
              No signing key is available for this project.
            </p>
          )}
        </CardContent>
        {source.isSuccess && publicKey && (
          <CardFooter className="tw:border-t tw:border-border">
            <Button
              type="button"
              variant="outline"
              onClick={() =>
                downloadBlob(
                  new Blob([publicKey.armored], {
                    type: "application/pgp-keys",
                  }),
                  `${project.replaceAll(":", "-")}.asc`,
                )
              }
            >
              Download public key (.asc)
            </Button>
          </CardFooter>
        )}
      </Card>
      {showManagement && (
        <section className="tw:space-y-3">
          <h3 className="tw:m-0 tw:text-base tw:font-semibold">
            Manage project key
          </h3>
          <div className="tw:flex tw:flex-wrap tw:gap-2">
            {actions.map((action) => {
              const { label, operation } = confirmation[action];
              if (
                !permissions?.[operation] ||
                (action === "create" ? hasOwnKey : !hasOwnKey)
              )
                return null;
              return (
                <Button
                  key={action}
                  type="button"
                  variant={
                    action === "create"
                      ? "default"
                      : action === "extend"
                        ? "outline"
                        : "destructive"
                  }
                  disabled={writesBlocked}
                  aria-haspopup="dialog"
                  onClick={(event) => open(action, event.currentTarget)}
                >
                  {label}
                </Button>
              );
            })}
          </div>
          {refreshing && !dialog?.open && (
            <p className="tw:m-0 tw:text-sm tw:text-muted-foreground">
              Refreshing signing key and permissions…
            </p>
          )}
        </section>
      )}
      <AlertDialog
        open={dialog?.open ?? false}
        onOpenChange={(open, details) => {
          if (open) return;
          if (submission.current?.updating) {
            details.cancel();
          } else {
            close();
          }
        }}
      >
        {dialog && (
          <AlertDialogContent
            className="tw:overscroll-contain"
            initialFocus={cancel}
            finalFocus={() =>
              invoker.current?.isConnected && !invoker.current.disabled
                ? invoker.current
                : heading.current
            }
          >
            <form method="post" onSubmit={submit} className="tw:grid tw:gap-4">
              <AlertDialogHeader className="tw:place-items-start tw:text-left">
                <AlertDialogTitle>
                  {confirmation[dialog.action].label}
                </AlertDialogTitle>
                <AlertDialogDescription>
                  {confirmation[dialog.action].description}
                </AlertDialogDescription>
              </AlertDialogHeader>
              {dialog.action !== "create" && dialog.key && (
                <p className="tw:m-0 tw:text-sm">
                  <span className="tw:block tw:text-muted-foreground">
                    Fingerprint
                  </span>
                  <code className="tw:font-mono tw:text-inherit tw:[overflow-wrap:anywhere]">
                    {dialog.key.fingerprint}
                  </code>
                </p>
              )}
              {dialog.action === "extend" && (
                <div className="tw:grid tw:gap-1.5">
                  <label
                    className="tw:text-sm tw:font-medium"
                    htmlFor={`${id}-days`}
                  >
                    Days to extend (optional)
                  </label>
                  <p
                    className="tw:m-0 tw:text-sm tw:text-muted-foreground"
                    id={`${id}-days-help`}
                  >
                    Enter a whole number from 0 to 99,999. Leave blank or enter
                    0 to use the signer’s default.
                  </p>
                  <Input
                    id={`${id}-days`}
                    name="days"
                    type="number"
                    min={0}
                    max={99999}
                    step={1}
                    ref={duration}
                    aria-describedby={`${id}-days-help`}
                    disabled={!canConfirm}
                  />
                </div>
              )}
              <p
                role="status"
                className={
                  writesBlocked
                    ? "tw:m-0 tw:text-sm tw:text-muted-foreground"
                    : "tw:sr-only"
                }
              >
                {change.isPending
                  ? "Updating signing key…"
                  : (refreshing || checking) &&
                    "Checking the signing key and permissions…"}
              </p>
              {dialogError && (
                <p
                  role="alert"
                  className="tw:m-0 tw:text-sm tw:text-status-failed-foreground"
                >
                  {dialogError}
                </p>
              )}
              <AlertDialogFooter className="tw:flex-col tw:sm:flex-row">
                <AlertDialogCancel
                  type="button"
                  ref={cancel}
                  disabled={change.isPending}
                >
                  Cancel
                </AlertDialogCancel>
                <AlertDialogAction
                  type="submit"
                  variant={
                    dialog.action === "replace" || dialog.action === "delete"
                      ? "destructive"
                      : "default"
                  }
                  disabled={!canConfirm}
                >
                  {confirmation[dialog.action].label}
                </AlertDialogAction>
              </AlertDialogFooter>
            </form>
          </AlertDialogContent>
        )}
      </AlertDialog>
    </div>
  );
}
