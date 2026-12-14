export const keys = {
  architectures: () => ["architectures"] as const,
  fileContent: (project: string, pkg: string, name: string, rev: number) =>
    ["project", project, "package", pkg, "content", name, rev] as const,
  projects: (q: string, all: boolean) => ["projects", q, all] as const,
  project: (project: string) => ["project", project, "overview"] as const,
  packages: (project: string) => ["project", project, "packages"] as const,
  package: (project: string, pkg: string) =>
    ["project", project, "package", pkg, "overview"] as const,
  files: (project: string, pkg: string, rev?: string) =>
    ["project", project, "package", pkg, "files", rev] as const,
  revisions: (project: string, pkg: string) =>
    ["project", project, "package", pkg, "revisions"] as const,
  results: (project: string) => ["project", project, "results"] as const,
  document: (
    project: string,
    pkg: string | undefined,
    kind: "meta" | "prjconf",
  ) => ["project", project, "document", pkg, kind] as const,
  log: (project: string, pkg: string, repository: string, arch: string) =>
    ["project", project, "log", pkg, repository, arch] as const,
};
