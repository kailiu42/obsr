export const places = {
  projects: { to: "/project", label: "Projects" },
  allProjects: { to: "/projects", label: "All Projects" },
  search: { to: "/search", label: "Search" },
  monitor: { to: "/monitor", label: "Monitor" },
  components: { to: "/components", label: "Components" },
  homeProject: {
    to: "/project/show/$project",
    label: "Your Home Project",
  },
} as const;

export function homeProjectName(login: string) {
  return `home:${login}`;
}
