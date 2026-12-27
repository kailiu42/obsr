import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { api, unwrap } from "../../api/client";
import { useSession } from "../../auth";
import { Button } from "../../components/ui/button";

const endpoint =
  "/ui-api/v1/projects/{layer}/packages/{package}/yocto/compositions";

export function LayerCompositions({
  project,
  pkg,
}: {
  project: string;
  pkg: string;
}) {
  const session = useSession();
  if (session.isError || !session.data) return null;
  const sessionKey = JSON.stringify([
    session.data.user?.login,
    session.data.expires_at,
  ]);
  return (
    <CompositionList
      key={JSON.stringify([project, pkg, sessionKey])}
      project={project}
      pkg={pkg}
      sessionKey={sessionKey}
    />
  );
}

function CompositionList({
  project,
  pkg,
  sessionKey,
}: {
  project: string;
  pkg: string;
  sessionKey: string;
}) {
  const [cursors, setCursors] = useState<(string | undefined)[]>([undefined]);
  const cursor = cursors.at(-1);
  const { data, isError, refetch } = useQuery({
    queryKey: ["yocto-compositions", sessionKey, project, pkg, cursor],
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(endpoint, {
          params: {
            path: { layer: project, package: pkg },
            query: { limit: 25, cursor },
          },
          signal,
        }),
      );
    },
    gcTime: 0,
    retry: false,
  });
  const next = isError ? undefined : data?.next_cursor;

  return (
    <section className="core-panel browse-panel">
      <div className="browse-panel-head">
        <h2>Composition builds</h2>
        <p className="core-muted">
          Build status belongs to each composition target, not this layer.
        </p>
      </div>
      {isError ? (
        <div className="core-toolbar">
          <p role="alert">Composition builds could not be loaded.</p>
          <Button variant="outline" onClick={() => void refetch()}>
            Retry
          </Button>
        </div>
      ) : !data ? (
        <p>Loading composition builds…</p>
      ) : (
        <>
          <p role="status">
            {data.total === 0
              ? "No visible composition targets use this recipe."
              : `${data.total} matches · Page ${cursors.length}`}
          </p>
          {data.compositions.length > 0 && (
            <div
              className="tw:overflow-x-auto"
              tabIndex={0}
              role="region"
              aria-label="Composition build results"
            >
              <table className="tw:w-full tw:text-left tw:text-sm tw:[&_td]:p-2 tw:[&_th]:p-2">
                <caption className="tw:sr-only">
                  Installed composition targets and package statuses
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Composition</th>
                    <th scope="col">Target</th>
                    <th scope="col">Package</th>
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {data.compositions.map(
                    ({ project, repository, arch, unit, status }) => (
                      <tr
                        key={JSON.stringify([project, repository, arch, unit])}
                      >
                        <th scope="row">
                          <Link
                            className="body-link"
                            aria-label={`${project} (${repository} / ${arch})`}
                            to="/projects/$project/yocto-builds/$repository/$arch"
                            params={{ project, repository, arch }}
                          >
                            {project}
                          </Link>
                        </th>
                        <td>
                          {repository} / {arch}
                        </td>
                        <td>
                          <Link
                            className="body-link"
                            aria-label={`${unit} in ${project} (${repository} / ${arch})`}
                            to="/projects/$project/yocto-builds/$repository/$arch/units/$unit"
                            params={{ project, repository, arch, unit }}
                          >
                            {unit}
                          </Link>
                        </td>
                        <td>{status ?? "Unknown"}</td>
                      </tr>
                    ),
                  )}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      {(cursors.length > 1 || next) && (
        <div className="core-toolbar">
          <Button
            variant="outline"
            disabled={cursors.length === 1}
            onClick={() => setCursors((all) => all.slice(0, -1))}
          >
            Previous
          </Button>
          <Button
            variant="outline"
            disabled={!next}
            onClick={() => next && setCursors((all) => [...all, next])}
          >
            Next
          </Button>
        </div>
      )}
    </section>
  );
}
