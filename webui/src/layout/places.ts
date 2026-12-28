export const places = {
  projects: { to: "/project", label: "Projects" },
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
