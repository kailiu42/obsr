import { expect, it } from "vitest";
import { paths } from "../../openapi/ui-api-v1.json";

const projects = "/ui-api/v1/projects";
const project = `${projects}/{project}`;
const packages = `${project}/packages`;
const pkg = `${packages}/{package}`;
const log = `${pkg}/repositories/{repository}/{arch}/log`;

it.each([
  ["listProjects", projects, "get"],
  ["getProject", project, "get"],
  ["listPackages", packages, "get"],
  ["getPackage", pkg, "get"],
  ["listFiles", `${pkg}/files`, "get"],
  ["listRevisions", `${pkg}/revisions`, "get"],
  ["getProjectResults", `${project}/results`, "get"],
  ["projectResultEvents", `${project}/results/events`, "get"],
  ["getBuildLog", log, "get"],
  ["streamBuildLog", `${log}/events`, "get"],
  ["downloadBuildLog", `${log}/download`, "get"],
  ["getProjectMeta", `${project}/meta`, "get"],
  ["putProjectMeta", `${project}/meta`, "put"],
  ["getPrjconf", `${project}/prjconf`, "get"],
  ["putPrjconf", `${project}/prjconf`, "put"],
  ["getPackageMeta", `${pkg}/meta`, "get"],
  ["putPackageMeta", `${pkg}/meta`, "put"],
])("publishes %s at %s (%s)", (id, path, method) => {
  expect(paths).toHaveProperty([path, method, "operationId"], id);
});
