import {
  useSuspenseInfiniteQuery,
  useSuspenseQuery,
} from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { packageOptions, revisionsOptions } from "../../api/queries/packages";
import { RevisionList } from "../../components/RevisionList";

function Revisions({
  params,
}: {
  params: { project: string; package: string };
}) {
  const revisions = useSuspenseInfiniteQuery(
    revisionsOptions(params.project, params.package),
  );
  return (
    <RevisionList
      pages={revisions.data.pages}
      {...revisions}
      digest={({ srcmd5 }) => srcmd5}
      digestLabel="Source MD5"
      empty="This package has no revisions."
      renderLink={({ rev }) => (
        <Link
          className="body-link"
          to="/package/show/$project/$package"
          params={params}
          search={{ rev }}
        >
          Revision {rev}
        </Link>
      )}
      renderVersion={({ version }) =>
        version && <span className="core-muted">Version {version}</span>
      }
    />
  );
}

export function PackageRevisionsPage() {
  const params = useParams({ from: "/package/revisions/$project/$package" });
  const { data } = useSuspenseQuery(
    packageOptions(params.project, params.package),
  );
  return (
    <div className="core-page source-page">
      <header className="core-header">
        <h2>Revisions</h2>
      </header>
      {data.permissions.source_access ? (
        <Revisions params={params} />
      ) : (
        <p className="core-muted">
          Access to this package's source is restricted.
        </p>
      )}
    </div>
  );
}
