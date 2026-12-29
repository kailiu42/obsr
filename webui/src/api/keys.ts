const packageBinaries = (project: string, pkg: string) =>
  ["project", project, "package", pkg, "binaries"] as const;
const packages = (project: string) => ["project", project, "packages"] as const;

export const keys = {
  configuration: () => ["configuration"] as const,
  components: () => ["components"] as const,
  workerStatus: () => ["workerStatus"] as const,
  projectKey: (project: string) => ["project", project, "key"] as const,
  flags: (project: string) => ["project", project, "flags"] as const,
  flagBaseline: (project: string) =>
    ["project", project, "flagBaseline"] as const,
  packageFlags: (project: string, pkg: string) =>
    ["project", project, "package", pkg, "flags"] as const,
  compositionCheck: (project: string, pkg: string) =>
    ["project", project, "yocto", "package", pkg, "check"] as const,
  roles: (project: string, pkg?: string) =>
    pkg
      ? (["project", project, "package", pkg, "roles"] as const)
      : (["project", project, "roles"] as const),
  rolePrincipals: (
    project: string,
    pkg: string | undefined,
    kind: "user" | "group",
    q: string,
    login: string | null,
  ) => ["rolePrincipals", project, pkg, kind, q, login] as const,
  packageBinaries,
  binaries: (project: string, pkg: string, repository: string, arch: string) =>
    [...packageBinaries(project, pkg), repository, arch] as const,
  architectures: () => ["architectures"] as const,
  fileContent: (
    project: string,
    pkg: string,
    name: string,
    rev: number | string,
  ) => ["project", project, "package", pkg, "content", name, rev] as const,
  projects: (q: string, all: boolean) => ["projects", q, all] as const,
  project: (project: string) => ["project", project, "overview"] as const,
  sccPolicy: (project: string, login: string | null) =>
    ["project", project, "sccPolicy", login] as const,
  packages,
  packagePage: (project: string, q: string, page: number, pageSize: number) =>
    [...packages(project), q, page, pageSize] as const,
  package: (project: string, pkg: string) =>
    ["project", project, "package", pkg, "overview"] as const,
  scmsync: (project: string, pkg?: string) =>
    pkg === undefined
      ? (["project", project, "scmsync"] as const)
      : (["project", project, "package", pkg, "scmsync"] as const),
  files: (project: string, pkg: string, rev?: string) =>
    ["project", project, "package", pkg, "files", rev] as const,
  revisions: (project: string, pkg: string) =>
    ["project", project, "package", pkg, "revisions"] as const,
  packageDiff: (
    project: string,
    pkg: string,
    mode: "diff" | "linkdiff",
    rev: number,
    orev?: number,
  ) => ["project", project, "package", pkg, mode, rev, orev] as const,
  serviceStatus: (project: string, pkg: string) =>
    ["project", project, "package", pkg, "services"] as const,
  services: (project: string, pkg: string, login: string | null) =>
    [...keys.serviceStatus(project, pkg), login] as const,
  buildResources: (
    project: string,
    source: string,
    build: string,
    repository: string,
    arch: string,
    login: string | null,
  ) =>
    [
      "project",
      project,
      "package",
      source,
      "resources",
      build,
      repository,
      arch,
      login,
    ] as const,
  resourcePolicy: (project: string, pkg: string, login: string | null) =>
    ["project", project, "package", pkg, "resourcePolicy", login] as const,
  resourceOptions: (login: string | null) =>
    ["resourceOptions", login] as const,
  resourcePools: (login: string) => ["resourcePools", login] as const,
  resourceStatistics: (login: string, days: number) =>
    ["resourceStatistics", login, days] as const,
  results: (project: string) => ["project", project, "results"] as const,
  history: (
    project: string,
    pkg: string | undefined,
    builds: boolean,
    query: object,
    login?: string,
  ) => ["project", project, "history", pkg, builds, query, login] as const,
  document: (
    project: string,
    pkg: string | undefined,
    kind: "meta" | "prjconf" | "yocto",
  ) => ["project", project, "document", pkg, kind] as const,
  log: (project: string, pkg: string, repository: string, arch: string) =>
    ["project", project, "log", pkg, repository, arch] as const,
  attemptLog: (path: object, offset: number, login?: string) =>
    ["attempt-log", path, offset, login] as const,
};
