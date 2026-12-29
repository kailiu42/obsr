import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import {
  originsOptions,
  originsPath,
  useChangeOrigin,
} from "../../api/queries/sourceAdmin";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import { Card, CardContent } from "../../components/ui/card";
import { useClientPagination } from "../../pagination/usePagination";
import {
  ConfirmSourceChange,
  Feedback,
  formLayout,
  quiet,
  readField,
  ReadState,
  row,
  rows,
  sectionHeading,
  SourceInput,
} from "./sourceAdminFields";

export function EgressTab({ login }: { login: string }) {
  const query = useQuery(originsOptions(login));
  const add = useChangeOrigin(login);
  const remove = useChangeOrigin(login);
  const title = useId();
  const [removed, setRemoved] = useState("");
  const { items, pagination } = useClientPagination(query.data ?? [], login);

  return (
    <section className="tw:grid tw:min-w-0 tw:gap-4">
      <header className="tw:grid tw:gap-1">
        <h2 className={sectionHeading}>Outbound origins</h2>
        <p className={quiet}>
          Allow an exact public HTTPS hostname and port. This does not permit
          private IP access; private-network exceptions are configured only in
          the deployment.
        </p>
      </header>
      {query.isError || !query.data ? (
        <ReadState query={query} label="outbound origins" />
      ) : (
        <>
          <Card size="sm">
            <CardContent>
              <form
                aria-labelledby={title}
                action={originsPath}
                method="post"
                className={formLayout}
                onSubmit={(event) => {
                  event.preventDefault();
                  if (add.isPending) return;
                  const form = event.currentTarget;
                  const fields = new FormData(form);
                  add.mutate(
                    {
                      kind: "add",
                      origin: {
                        host: readField(fields, "host"),
                        port: Number(readField(fields, "port")),
                      },
                    },
                    { onSuccess: () => form.reset() },
                  );
                }}
              >
                <h3
                  id={title}
                  className="tw:m-0! tw:text-base tw:font-semibold"
                >
                  Allow an outbound origin
                </h3>
                <SourceInput
                  label="Public hostname (required)"
                  name="host"
                  hint="Enter a lower-case DNS name without a scheme, path, or wildcard."
                  required
                />
                <SourceInput
                  label="HTTPS port (required)"
                  name="port"
                  type="number"
                  min={1}
                  max={65535}
                  step={1}
                  defaultValue={443}
                  required
                />
                <Button
                  type="submit"
                  className="tw:justify-self-start"
                  disabled={add.isPending}
                >
                  Add origin
                </Button>
                <Feedback
                  error={add.error}
                  status={add.isPending ? "Adding origin…" : add.data}
                />
              </form>
            </CardContent>
          </Card>
          <Feedback status={removed} />
          {query.data.length ? (
            <ul className={rows} role="list">
              {items.map(({ host, port, created_by }) => {
                const origin = `https://${host}:${port}`;
                return (
                  <li className={row} key={origin}>
                    <div className="tw:flex tw:flex-wrap tw:items-start tw:justify-between tw:gap-3">
                      <div className="tw:grid tw:min-w-0 tw:gap-1">
                        <h3 className="tw:m-0! tw:text-base tw:font-semibold">
                          {origin}
                        </h3>
                        <p className={quiet}>Added by {created_by}</p>
                      </div>
                      <ConfirmSourceChange
                        action="Remove"
                        target={origin}
                        description="This hostname and port will no longer be on the outbound allowlist."
                        path={originsPath}
                        disabled={remove.isPending}
                        run={async () => {
                          setRemoved("");
                          setRemoved(
                            await remove.mutateAsync({
                              kind: "remove",
                              origin: { host, port },
                            }),
                          );
                        }}
                      />
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className={quiet}>No public HTTPS origins allowlisted.</p>
          )}
          {items.length > 0 && (
            <Pagination {...pagination} label="Outbound origins" />
          )}
        </>
      )}
    </section>
  );
}
