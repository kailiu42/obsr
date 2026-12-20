import { useInfiniteQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ArrowRight, FolderGit2, Layers3 } from "lucide-react";
import { useEffect } from "react";
import { projectsOptions } from "../api/queries/projects";
import { InView } from "../components/motion-primitives/in-view";
import { SlidingNumber } from "../components/motion-primitives/sliding-number";
import { Spotlight } from "../components/motion-primitives/spotlight";
import { TextEffect } from "../components/motion-primitives/text-effect";
import { Button, buttonVariants } from "../components/ui/button";
import { Card } from "../components/ui/card";
import "./core.css";

export function HomePage() {
  const projects = useInfiniteQuery(projectsOptions());
  const items = projects.data?.pages[0]?.items;

  useEffect(() => {
    document.title = "Welcome to OBSR – OBSR";
  }, []);

  return (
    <div className="core-page core-dashboard">
      <header className="core-dashboard-intro">
        <div aria-hidden="true" className="core-dashboard-mark">
          <Layers3 />
        </div>
        <TextEffect as="h1" per="word" preset="fade">
          Welcome to OBSR
        </TextEffect>
        <p className="core-muted">
          Build and distribute software packages across Linux distributions.
          Start with a project to find its packages, build results, and logs.
        </p>
        <Link
          to="/project"
          data-slot="button"
          className={`${buttonVariants()} core-primary-link`}
        >
          Browse Projects{" "}
          <ArrowRight aria-hidden="true" data-icon="inline-end" />
        </Link>
      </header>
      <section aria-labelledby="dashboard-projects">
        <div className="core-header core-dashboard-projects">
          <h2 id="dashboard-projects">Public Projects</h2>
          {items && (
            <span className="core-dashboard-count">
              <SlidingNumber value={items.length} /> on the first page
            </span>
          )}
        </div>
        {projects.isPending ? (
          <p className="core-muted" role="status">
            Loading projects…
          </p>
        ) : !items ? (
          <div className="core-toolbar">
            <p className="core-error" role="alert">
              Could not load projects.
            </p>
            <Button
              variant="outline"
              disabled={projects.isFetching}
              onClick={() => void projects.refetch()}
            >
              {projects.isFetching ? "Retrying…" : "Retry"}
            </Button>
          </div>
        ) : items.length === 0 ? (
          <InView once>
            <p className="core-panel core-dashboard-empty core-muted">
              No public projects are available.
            </p>
          </InView>
        ) : (
          <ul className="core-dashboard-grid">
            {items.slice(0, 6).map(({ name, title }) => (
              <li key={name}>
                <Card className="core-dashboard-card">
                  <Spotlight className="core-dashboard-light" />
                  <Link to="/project/show/$project" params={{ project: name }}>
                    <FolderGit2 aria-hidden="true" />
                    <span>
                      <strong>{name}</strong>
                      {title && <span className="core-muted">{title}</span>}
                    </span>
                    <ArrowRight aria-hidden="true" />
                  </Link>
                </Card>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
