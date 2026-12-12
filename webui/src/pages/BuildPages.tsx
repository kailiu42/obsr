import { Link, useParams } from "@tanstack/react-router";
import { PageHeading } from "./PageHeading";

export function HomePage() {
  return (
    <div className="welcome-panel">
      <PageHeading title="Welcome to OBSR" />
      <p>
        OBSR is a Rust rewrite of the Open Build Service, a platform for
        building and distributing software packages across Linux distributions.
      </p>
      <Link className="btn btn-primary" to="/project">
        Projects
      </Link>
    </div>
  );
}

export function ProjectsPage() {
  return (
    <>
      <PageHeading title="Projects" />
      <p>Project listings are not available yet.</p>
    </>
  );
}

export function ProjectPage() {
  const { project } = useParams({ from: "/project/show/$project" });

  return (
    <>
      <PageHeading title={project} />
      <p>Project details are not available yet.</p>
    </>
  );
}

export function PackagePage() {
  const { project, package: packageName } = useParams({
    from: "/package/show/$project/$package",
  });

  return (
    <>
      <PageHeading title={packageName} />
      <p>
        Package in project{" "}
        <Link to="/project/show/$project" params={{ project }}>
          {project}
        </Link>
        . Package details are not available yet.
      </p>
    </>
  );
}
