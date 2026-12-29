import { useQuery, useSuspenseQuery } from "@tanstack/react-query";
import {
  Link,
  useNavigate,
  useParams,
  useSearch,
} from "@tanstack/react-router";
import {
  filesOptions,
  packageOptions,
  revisionsOptions,
} from "../../api/queries/packages";
import { RevisionList } from "../../components/RevisionList";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { useCursorPagination } from "../../pagination/usePagination";
import { PackageRevisionDiff } from "./PackageRevisionDiff";

const from = "/package/revisions/$project/$package";
type Params = { project: string; package: string };

function Revisions({ params }: { params: Params }) {
  const { cursor, pageSize, getPagination } = useCursorPagination(
    JSON.stringify([params.project, params.package]),
  );
  const revisions = useQuery(
    revisionsOptions(
      params.project,
      params.package,
      pageSize,
      cursor === undefined ? undefined : Number(cursor),
    ),
  );
  const items = revisions.isError ? [] : (revisions.data?.items ?? []);
  const next = revisions.isError ? undefined : revisions.data?.next_before;
  return (
    <RevisionList
      items={items}
      pagination={getPagination(
        revisions.isError ? undefined : revisions.data?.items.length,
        next == null ? undefined : String(next),
      )}
      digest={({ srcmd5 }) => srcmd5}
      digestLabel="Source MD5"
      empty="This package has no revisions."
      status={revisions.isPending ? "Loading revisions…" : undefined}
      retry={revisions.isError ? () => void revisions.refetch() : undefined}
      renderLink={({ rev }) => (
        <>
          <Link
            className="body-link"
            to="/package/show/$project/$package"
            params={params}
            search={{ rev }}
          >
            Revision {rev}
          </Link>
          <Link
            className="body-link"
            to={from}
            params={params}
            search={{ rev }}
          >
            Compare revision {rev}
          </Link>
        </>
      )}
      renderVersion={({ version }) =>
        version && <span className="core-muted">Version {version}</span>
      }
    />
  );
}

function Comparison({
  params,
  rev,
  orev,
  mode = "diff",
}: {
  params: Params;
  rev: number;
  orev?: number;
  mode?: "diff" | "linkdiff";
}) {
  const navigate = useNavigate({ from });
  const files = useQuery(
    filesOptions(params.project, params.package, String(rev)),
  );
  const linked =
    files.isSuccess && files.data.files.some(({ name }) => name === "_link");
  return (
    <>
      <div className="core-toolbar">
        <Link className="body-link" to={from} params={params} search={{}}>
          Back to revisions
        </Link>
        {mode === "linkdiff" ? (
          <Link
            className="body-link"
            to={from}
            params={params}
            search={{ rev }}
          >
            Revision diff
          </Link>
        ) : linked ? (
          <Link
            className="body-link"
            to={from}
            params={params}
            search={{ rev, mode: "linkdiff" }}
          >
            Linkdiff
          </Link>
        ) : null}
      </div>
      {mode === "diff" && (
        <form
          key={`${rev}:${orev ?? ""}`}
          className="core-toolbar"
          onSubmit={(event) => {
            event.preventDefault();
            const base = new FormData(event.currentTarget).get("orev");
            void navigate({
              search: { rev, orev: base === "" ? undefined : Number(base) },
              hash: "",
            });
          }}
        >
          <label>
            Base revision
            <Input
              name="orev"
              type="number"
              min={0}
              max={Number.MAX_SAFE_INTEGER}
              step={1}
              placeholder="Previous revision"
              defaultValue={orev}
            />
          </label>
          <Button type="submit" variant="outline">
            Compare
          </Button>
        </form>
      )}
      <PackageRevisionDiff
        project={params.project}
        packageName={params.package}
        rev={rev}
        orev={orev}
        mode={mode}
      />
    </>
  );
}

export function PackageRevisionsPage() {
  const params = useParams({ from });
  const search = useSearch({ from });
  const { data } = useSuspenseQuery(
    packageOptions(params.project, params.package),
  );
  return (
    <div className="core-page source-page">
      <header className="core-header">
        <h2>Revisions</h2>
      </header>
      {data.permissions.source_access ? (
        search.rev === undefined ? (
          <Revisions params={params} />
        ) : (
          <Comparison params={params} {...search} rev={search.rev} />
        )
      ) : (
        <p className="core-muted">
          Access to this package's source is restricted.
        </p>
      )}
    </div>
  );
}
