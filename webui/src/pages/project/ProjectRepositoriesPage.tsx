import { useSuspenseQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { projectOptions } from "../../api/queries/projects";

export function ProjectRepositoriesPage() {
  const { project } = useParams({ from: "/repositories/$project" });
  const {
    data: { repositories },
  } = useSuspenseQuery(projectOptions(project));
  return (
    <>
      <h2>Repositories</h2>
      {repositories.length ? (
        <table className="table">
          <caption className="visually-hidden">
            Repositories for {project}
          </caption>
          <thead>
            <tr>
              <th scope="col">Repository</th>
              <th scope="col">Paths</th>
              <th scope="col">Architectures</th>
            </tr>
          </thead>
          <tbody>
            {repositories.map(({ name, paths, archs }) => (
              <tr key={name}>
                <th scope="row">{name}</th>
                <td>
                  {paths.length ? (
                    <ol className="mb-0 ps-3">
                      {paths.map((path) => (
                        <li key={`${path.project}/${path.repository}`}>
                          <Link
                            to="/repositories/$project"
                            params={{ project: path.project }}
                          >
                            {path.project}/{path.repository}
                          </Link>
                        </li>
                      ))}
                    </ol>
                  ) : (
                    "None"
                  )}
                </td>
                <td>{archs.join(", ") || "None"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p>No repositories configured.</p>
      )}
    </>
  );
}
