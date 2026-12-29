import { useQueries } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { api, unwrap, type Schema } from "../../api/client";
import { problemMessage } from "../../api/problemMessage";
import { Pagination } from "../../components/Pagination";
import { Button } from "../../components/ui/button";
import { pageSizes } from "../../pagination/pageSizePreference";
import { useClientPagination } from "../../pagination/usePagination";

const graphPath =
  "/ui-api/v1/projects/{project}/yocto/plans/{repo}/{arch}/units/{unit}/graph";
const directions = [
  ["deps", "dependencies"],
  ["rdeps", "reverse dependencies"],
] as const;

type Direction = "both" | (typeof directions)[number][0];
type Expansion = { unit: string; direction: Direction };
type Target = { project: string; repository: string; arch: string };
type Props = {
  target: Target;
  unit: string;
  scope: readonly unknown[];
  read: <T>(signal: AbortSignal, request: () => Promise<T>) => Promise<T>;
};

export function UnitLink({ target, unit }: { target: Target; unit: string }) {
  return (
    <Link
      className="body-link"
      to="/projects/$project/yocto-builds/$repository/$arch/units/$unit"
      params={{ ...target, unit }}
    >
      <code>{unit}</code>
    </Link>
  );
}

function mergeUnitGraphs(graphs: Iterable<Schema["YoctoGraph"]>) {
  const nodes = new Map<string, Set<string>>();
  let truncated = false;
  function ensureNode(unit: string) {
    let node = nodes.get(unit);
    if (!node) {
      node = new Set();
      nodes.set(unit, node);
    }
    return node;
  }
  for (const graph of graphs) {
    truncated ||= graph.truncated;
    for (const unit of graph.nodes) ensureNode(unit);
    for (const edge of graph.edges) {
      ensureNode(edge.from).add(edge.to);
      ensureNode(edge.to);
    }
  }
  return { nodes, truncated };
}

function KnownDependencies({
  target,
  node,
  dependencies,
}: {
  target: Target;
  node: string;
  dependencies: ReadonlySet<string>;
}) {
  const { items, pagination } = useClientPagination(Array.from(dependencies));
  return (
    <>
      <ul>
        {items.map((dependency) => (
          <li key={dependency}>
            <UnitLink target={target} unit={dependency} />
          </li>
        ))}
      </ul>
      {dependencies.size > pageSizes[0] && (
        <Pagination {...pagination} label={`Dependencies of ${node}`} />
      )}
    </>
  );
}

export function UnitGraph({ target, unit, scope, read }: Props) {
  const [expansions, setExpansions] = useState<Expansion[]>([
    { unit, direction: "both" },
  ]);
  const results = useQueries({
    queries: expansions.map(({ unit, direction }) => ({
      queryKey: [...scope, "graph", unit, direction],
      retry: false,
      staleTime: Infinity,
      gcTime: 0,
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        read(signal, async () =>
          unwrap(
            await api.GET(graphPath, {
              params: {
                path: {
                  project: target.project,
                  repo: target.repository,
                  arch: target.arch,
                  unit,
                },
                query: { direction, depth: 1 },
              },
              signal,
            }),
          ),
        ),
    })),
  });
  const { nodes, truncated } = mergeUnitGraphs(
    results.flatMap((result) => (result.isSuccess ? [result.data] : [])),
  );
  const graph = useClientPagination(Array.from(nodes), JSON.stringify(scope));
  const byUnit = new Map<
    string,
    Map<Direction, (typeof results)[number] | undefined>
  >();
  expansions.forEach(({ unit, direction }, index) => {
    let byDirection = byUnit.get(unit);
    if (!byDirection) {
      byDirection = new Map();
      byUnit.set(unit, byDirection);
    }
    byDirection.set(direction, results[index]);
  });
  const initial = results[0];
  const pending = results.some((result) => result.isFetching);

  return (
    <section aria-labelledby="yocto-unit-graph">
      <h3 id="yocto-unit-graph">Dependency graph</h3>
      <p className="browse-note">
        Each row shows what a unit needs. Expand reverse dependencies to see
        which other units need it.
      </p>
      {pending && <p role="status">Loading graph neighbors…</p>}
      {initial?.isError && (
        <div>
          <p role="alert">
            Could not load the dependency graph: {problemMessage(initial.error)}
          </p>
          <Button type="button" onClick={() => void initial.refetch()}>
            Retry graph
          </Button>
        </div>
      )}
      {truncated && <p role="status">Graph results were truncated.</p>}
      {nodes.size > 0 && (
        <div
          className="core-scroll"
          role="region"
          tabIndex={0}
          aria-label="Dependency graph units"
        >
          <table className="core-table">
            <caption className="tw:sr-only">Dependency graph units</caption>
            <thead>
              <tr>
                <th scope="col">Unit</th>
                <th scope="col">Known dependencies</th>
                <th scope="col">Expand neighbors</th>
              </tr>
            </thead>
            <tbody>
              {graph.items.map(([node, dependencies]) => (
                <tr key={node}>
                  <th scope="row">
                    {node === unit ? (
                      <code>{node}</code>
                    ) : (
                      <UnitLink target={target} unit={node} />
                    )}
                  </th>
                  <td>
                    {dependencies.size === 0 ? (
                      "None shown"
                    ) : (
                      <KnownDependencies
                        target={target}
                        node={node}
                        dependencies={dependencies}
                      />
                    )}
                  </td>
                  <td>
                    {directions.map(([direction, label]) => {
                      const previous = byUnit.get(node)?.get(direction);
                      const unavailable =
                        (node === unit &&
                          initial?.isSuccess &&
                          !initial.data.truncated) ||
                        previous?.isFetching ||
                        previous?.isSuccess;
                      return (
                        <div key={direction}>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            aria-label={`Expand ${label} of ${node}`}
                            aria-disabled={unavailable}
                            onClick={() => {
                              if (unavailable) return;
                              if (previous) {
                                void previous.refetch();
                              } else {
                                setExpansions((current) =>
                                  current.some(
                                    (item) =>
                                      item.unit === node &&
                                      item.direction === direction,
                                  )
                                    ? current
                                    : [...current, { unit: node, direction }],
                                );
                              }
                            }}
                          >
                            {previous?.isError ? `Retry ${label}` : label}
                          </Button>
                          {previous?.isError && (
                            <p role="alert">{problemMessage(previous.error)}</p>
                          )}
                        </div>
                      );
                    })}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {nodes.size > 0 && (
        <Pagination {...graph.pagination} label="Dependency graph units" />
      )}
    </section>
  );
}
