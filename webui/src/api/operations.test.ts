import { expect, it } from "vitest";
import { paths } from "../../openapi/ui-api-v1.json";

const projects = "/ui-api/v1/projects";
const project = `${projects}/{project}`;
const packages = `${project}/packages`;
const pkg = `${packages}/{package}`;
const log = `${pkg}/repositories/{repository}/{arch}/log`;
const resources = `${pkg}/repositories/{repository}/{arch}/resources`;
const layer = `${project}/layer`;
const snapshots = `${layer}/snapshots`;
const yocto = `${project}/yocto`;
const scm = `${project}/scmsync`;
const packageScm = `${pkg}/scmsync`;
const domains = "/ui-api/v1/yocto/domains";
const credentials = "/ui-api/v1/scm/credentials";
const origins = "/ui-api/v1/egress/origins";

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
  ["getProjectRolePrincipals", `${project}/roles/principals`, "get"],
  ["getPackageRolePrincipals", `${pkg}/roles/principals`, "get"],
  ["listFiles", `${pkg}/files`, "get"],
  ["listRevisions", `${pkg}/revisions`, "get"],
  ["getPackageDiff", `${pkg}/diff`, "get"],
  ["getPackageLinkDiff", `${pkg}/linkdiff`, "get"],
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
  ["getProjectSccPolicy", `${project}/scc-policy`, "get"],
  ["putProjectSccPolicy", `${project}/scc-policy`, "put"],
  ["getPrjconf", `${project}/prjconf`, "get"],
  ["putPrjconf", `${project}/prjconf`, "put"],
  ["getPackageMeta", `${pkg}/meta`, "get"],
  ["putPackageMeta", `${pkg}/meta`, "put"],
  ["listLayerSnapshots", snapshots, "get"],
  ["getLayerTree", `${snapshots}/{id}/tree`, "get"],
  ["getLayerFile", `${snapshots}/{id}/file`, "get"],
  ["getLayerDiff", `${layer}/diff`, "get"],
  ["getYoctoRole", yocto, "get"],
  ["putYoctoRole", yocto, "put"],
  ["getYoctoConfig", `${yocto}/config`, "get"],
  ["putYoctoConfig", `${yocto}/config`, "put"],
  ["listYoctoConfigRevisions", `${yocto}/config/revisions`, "get"],
  ["putYoctoProjectDomain", `${yocto}/domain`, "put"],
  ["getProjectScmsync", scm, "get"],
  ["putProjectScmsync", scm, "put"],
  ["syncProjectScmsync", `${scm}/sync`, "post"],
  ["getPackageScmsync", packageScm, "get"],
  ["putPackageScmsync", packageScm, "put"],
  ["syncPackageScmsync", `${packageScm}/sync`, "post"],
  ["listYoctoDomains", domains, "get"],
  ["createYoctoDomain", domains, "post"],
  ["updateYoctoDomain", `${domains}/{name}`, "put"],
  ["deleteYoctoDomain", `${domains}/{name}`, "delete"],
  ["listScmCredentials", credentials, "get"],
  ["registerScmCredential", credentials, "post"],
  ["deleteScmCredential", `${credentials}/{name}`, "delete"],
  [
    "grantDomainScmCredential",
    `${credentials}/{name}/grants/domains/{domain}`,
    "put",
  ],
  [
    "revokeDomainScmCredential",
    `${credentials}/{name}/grants/domains/{domain}`,
    "delete",
  ],
  [
    "grantProjectScmCredential",
    `${credentials}/{name}/grants/projects/{project}`,
    "put",
  ],
  [
    "revokeProjectScmCredential",
    `${credentials}/{name}/grants/projects/{project}`,
    "delete",
  ],
  ["listEgressOrigins", origins, "get"],
  ["addEgressOrigin", origins, "post"],
  ["removeEgressOrigin", origins, "delete"],
])("publishes %s at %s (%s)", (id, path, method) => {
  expect(paths).toHaveProperty([path, method, "operationId"], id);
});
