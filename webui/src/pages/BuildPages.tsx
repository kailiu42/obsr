import { Link } from "@tanstack/react-router";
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
