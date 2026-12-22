import { expect, it } from "vitest";
import { paths } from "../../openapi/ui-api-v1.json";

const projects = "/ui-api/v1/projects";
const project = `${projects}/{project}`;
const packages = `${project}/packages`;
const pkg = `${packages}/{package}`;
const log = `${pkg}/repositories/{repository}/{arch}/log`;
const resources = `${pkg}/repositories/{repository}/{arch}/resources`;

it.each([
  ["listArchitectures", "/ui-api/v1/architectures", "get"],
  ["createProject", projects, "post"],
  ["createPackage", packages, "post"],
  ["putProjectRepositories", `${project}/repositories`, "put"],
  ["uploadSourceBlob", `${pkg}/blobs/{file}`, "put"],
  ["getSourceFile", `${pkg}/files/{file}`, "get"],
  ["commitSources", `${pkg}/commits`, "post"],
  ["rebuildPackages", `${project}/rebuild`, "post"],
  ["listProjects", projects, "get"],
  ["getProject", project, "get"],
  ["listPackages", packages, "get"],
  ["getPackage", pkg, "get"],
  ["listFiles", `${pkg}/files`, "get"],
  ["listRevisions", `${pkg}/revisions`, "get"],
  ["getSourceServices", `${pkg}/services`, "get"],
  ["runSourceServices", `${pkg}/services/runs`, "post"],
  ["mergeSourceServices", `${pkg}/services/merge`, "post"],
  ["sourceServiceEvents", `${pkg}/services/events`, "get"],
  ["getProjectResults", `${project}/results`, "get"],
  ["projectResultEvents", `${project}/results/events`, "get"],
  ["getBuildLog", log, "get"],
  ["streamBuildLog", `${log}/events`, "get"],
  ["downloadBuildLog", `${log}/download`, "get"],
  ["getBuildResources", resources, "get"],
  ["resetBuildResourceProfile", `${resources}/profile`, "delete"],
  ["getPackageResourcePolicy", `${pkg}/resource-policy`, "get"],
  ["putPackageResourcePolicy", `${pkg}/resource-policy`, "put"],
  ["getResourceOptions", "/ui-api/v1/resource-options", "get"],
  ["getResourcePools", "/ui-api/v1/resource-pools", "get"],
  ["getResourceStatistics", "/ui-api/v1/resource-statistics", "get"],
  ["getProjectMeta", `${project}/meta`, "get"],
  ["putProjectMeta", `${project}/meta`, "put"],
  ["getPrjconf", `${project}/prjconf`, "get"],
  ["putPrjconf", `${project}/prjconf`, "put"],
  ["getPackageMeta", `${pkg}/meta`, "get"],
  ["putPackageMeta", `${pkg}/meta`, "put"],
])("publishes %s at %s (%s)", (id, path, method) => {
  expect(paths).toHaveProperty([path, method, "operationId"], id);
});
