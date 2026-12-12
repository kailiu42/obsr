import { icons } from "../icons";

export const places = {
  projects: { to: "/project", label: "Projects", icon: icons.projects },
  homeProject: {
    to: "/project/show/$project",
    label: "Your Home Project",
    icon: icons.homeProject,
  },
} as const;

export function homeProjectName(login: string) {
  return `home:${login}`;
}
