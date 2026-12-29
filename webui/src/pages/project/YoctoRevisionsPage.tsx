import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { yoctoRevisionsOptions } from "../../api/queries/yocto";
import { RevisionList } from "../../components/RevisionList";
import { useCursorPagination } from "../../pagination/usePagination";

export function YoctoRevisionsPage() {
  const params = useParams({ from: "/projects/$project/yocto/revisions" });
  const { cursor, pageSize, getPagination } = useCursorPagination(
    params.project,
  );
  const revisions = useQuery(
    yoctoRevisionsOptions(
      params.project,
      pageSize,
      cursor === undefined ? undefined : Number(cursor),
    ),
  );
  const items = revisions.isError ? [] : (revisions.data?.items ?? []);
  const next = revisions.isError ? undefined : revisions.data?.next_before;
  return (
    <section className="core-page source-page">
      <header className="core-header">
        <h2>Yocto configuration revisions</h2>
        <Link
          className="body-link"
          to="/projects/$project/yocto"
          params={params}
        >
          Current configuration
        </Link>
      </header>
      <RevisionList
        items={items}
        pagination={getPagination(
          revisions.isError ? undefined : revisions.data?.items.length,
          next == null ? undefined : String(next),
        )}
        digest={({ sha256 }) => sha256}
        digestLabel="SHA-256"
        empty="This project has no Yocto configuration revisions."
        status={revisions.isPending ? "Loading revisions…" : undefined}
        retry={revisions.isError ? () => void revisions.refetch() : undefined}
        renderLink={({ rev }) => (
          <Link
            className="body-link"
            to="/projects/$project/yocto"
            params={params}
            search={{ rev }}
          >
            Revision {rev}
          </Link>
        )}
      />
    </section>
  );
}
