import { useSuspenseInfiniteQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { yoctoRevisionsOptions } from "../../api/queries/yocto";
import { RevisionList } from "../../components/RevisionList";

export function YoctoRevisionsPage() {
  const params = useParams({ from: "/projects/$project/yocto/revisions" });
  const revisions = useSuspenseInfiniteQuery(
    yoctoRevisionsOptions(params.project),
  );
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
        pages={revisions.data.pages}
        {...revisions}
        digest={({ sha256 }) => sha256}
        digestLabel="SHA-256"
        empty="This project has no Yocto configuration revisions."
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
