import {
  useId,
  useRef,
  useState,
  type ComponentProps,
  type ReactNode,
} from "react";
import type { UseQueryResult } from "@tanstack/react-query";
import {
  sourceAdminMessage,
  useSourceAdminDenial,
} from "../../api/queries/sourceAdmin";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "../../components/ui/alert-dialog";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { AdminReadError } from "./AdminPage";

export const quiet = "tw:m-0! tw:text-sm tw:text-muted-foreground";
export const sectionHeading = "tw:m-0! tw:text-lg tw:font-semibold";
export const formLayout = "tw:grid tw:min-w-0 tw:max-w-xl tw:gap-3";
export const rows =
  "tw:m-0! tw:grid tw:min-w-0 tw:list-none tw:divide-y tw:divide-border tw:p-0!";
export const row =
  "tw:grid tw:min-w-0 tw:gap-3 tw:py-4 tw:first:pt-0 tw:[overflow-wrap:anywhere]";

export function SourceAdminGate({
  login,
  children,
}: {
  login: string;
  children: ReactNode;
}) {
  const denied = useSourceAdminDenial(login);
  return denied ? <Feedback error={denied} /> : children;
}

export function ReadState({
  query,
  label,
}: {
  query: UseQueryResult<unknown>;
  label: string;
}) {
  return query.isError ? (
    <AdminReadError
      message={`Could not load ${label}. ${sourceAdminMessage(query.error)}`}
      busy={query.isFetching}
      retry={() => void query.refetch()}
    />
  ) : (
    <p className={quiet}>Loading {label}…</p>
  );
}

export function Feedback({
  error,
  status,
}: {
  error?: unknown;
  status?: string;
}) {
  return (
    <>
      {error != null && (
        <p
          role="alert"
          className="tw:m-0! tw:text-sm tw:text-status-failed-foreground tw:[overflow-wrap:anywhere]"
        >
          {sourceAdminMessage(error)}
        </p>
      )}
      <p role="status" className={status ? quiet : "tw:sr-only"}>
        {status}
      </p>
    </>
  );
}

type FieldProps = ComponentProps<typeof Input> & {
  label: string;
  hint?: string;
};

export function SourceInput({ label, hint, ...props }: FieldProps) {
  const id = useId();
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-1">
      <label className="tw:text-sm tw:font-medium" htmlFor={id}>
        {label}
      </label>
      {hint && (
        <p id={`${id}-hint`} className={quiet}>
          {hint}
        </p>
      )}
      <Input
        id={id}
        aria-describedby={hint ? `${id}-hint` : undefined}
        autoCapitalize="none"
        autoComplete="off"
        spellCheck={false}
        {...props}
      />
    </div>
  );
}

export function SourceSelect({
  label,
  children,
  ...props
}: ComponentProps<"select"> & { label: string }) {
  const id = useId();
  return (
    <div className="tw:grid tw:min-w-0 tw:gap-1">
      <label className="tw:text-sm tw:font-medium" htmlFor={id}>
        {label}
      </label>
      <select
        id={id}
        className="tw:box-border tw:h-9 tw:w-full tw:min-w-0 tw:rounded-md tw:border tw:border-input tw:bg-background tw:px-2 tw:text-sm tw:text-foreground tw:focus-visible:outline-2 tw:focus-visible:outline-focus"
        {...props}
      >
        {children}
      </select>
    </div>
  );
}

export function readField(form: FormData, name: string) {
  return String(form.get(name) ?? "").trim();
}

// The login-keyed gate owns the lifetime; paging only unmounts individual rows.
export function useSourceDrafts<Draft extends object>() {
  const [drafts, setDrafts] = useState(() => new Map<string, Draft>());
  return {
    drafts,
    storeDraft(name: string, draft: Draft) {
      setDrafts((current) => new Map(current).set(name, draft));
    },
    clearDraft(name: string, submitted?: Draft) {
      setDrafts((current) => {
        const draft = current.get(name);
        // A save can finish after the row remounts and receives another edit.
        if (!draft || (submitted && draft !== submitted)) return current;
        const next = new Map(current);
        next.delete(name);
        return next;
      });
    },
  };
}

export function ConfirmSourceChange({
  action,
  target,
  description,
  disabled,
  path,
  run,
}: {
  action: string;
  target: string;
  description: string;
  disabled?: boolean;
  path: string;
  run: () => Promise<unknown>;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const cancel = useRef<HTMLButtonElement>(null);

  return (
    <AlertDialog
      open={open}
      onOpenChange={(next, details) => {
        if (busy) {
          details.cancel();
          return;
        }
        if (next) setError(null);
        setOpen(next);
      }}
    >
      <AlertDialogTrigger
        render={
          <Button
            type="button"
            variant="destructive-outline"
            disabled={disabled}
          />
        }
      >
        {action}
        <span className="tw:sr-only"> {target}</span>
      </AlertDialogTrigger>
      <AlertDialogContent initialFocus={cancel}>
        <form
          action={path}
          method="post"
          className="tw:grid tw:min-w-0 tw:gap-4"
          onSubmit={async (event) => {
            event.preventDefault();
            if (busy) return;
            setError(null);
            setBusy(true);
            try {
              await run();
              setOpen(false);
            } catch (failure) {
              setError(failure);
            } finally {
              setBusy(false);
            }
          }}
        >
          <AlertDialogHeader className="tw:place-items-start tw:text-left tw:[overflow-wrap:anywhere]">
            <AlertDialogTitle>
              {action} {target}?
            </AlertDialogTitle>
            <AlertDialogDescription>{description}</AlertDialogDescription>
          </AlertDialogHeader>
          <Feedback
            error={error}
            status={busy ? "Applying change…" : undefined}
          />
          <AlertDialogFooter className="tw:flex-col tw:sm:flex-row">
            <AlertDialogCancel type="button" ref={cancel} disabled={busy}>
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              type="submit"
              variant="destructive"
              disabled={busy}
            >
              {action}
            </AlertDialogAction>
          </AlertDialogFooter>
        </form>
      </AlertDialogContent>
    </AlertDialog>
  );
}
