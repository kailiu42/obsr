import type { Schema } from "../../api/client";

type Configuration = Schema["InstanceConfiguration"];
type Edit = Schema["ConfigurationEdit"];
type EditKey = keyof Edit;
type KeysWith<T> = {
  [K in EditKey]-?: NonNullable<Edit[K]> extends T ? K : never;
}[EditKey];
type NullableText = {
  [K in KeysWith<string>]: null extends Configuration[K] ? K : never;
}[KeysWith<string>];

export type ConfigurationField = { label: string } & (
  | { name: KeysWith<boolean>; kind: "checkbox" }
  | {
      name: Exclude<KeysWith<string>, NullableText>;
      kind: "text" | "textarea";
      nullable?: false;
    }
  | { name: NullableText; kind: "text" | "textarea"; nullable: true }
  | { name: "cleanup_after_days"; kind: "number"; help: string }
  | { name: "schedulers"; kind: "schedulers"; help: string }
);

export const configurationGroups: readonly {
  id:
    | "site-identity"
    | "access-projects"
    | "build-cleanup"
    | "services-network"
    | "account-policy";
  label: string;
  title?: string;
  fields: readonly ConfigurationField[];
}[] = [
  {
    id: "site-identity",
    label: "Site identity",
    fields: [
      { name: "name", label: "Instance name", kind: "text" },
      { name: "title", label: "Site title", kind: "text" },
      { name: "description", label: "Description", kind: "textarea" },
      {
        name: "admin_email",
        label: "Administrator email",
        kind: "text",
        nullable: true,
      },
      { name: "theme", label: "Theme", kind: "text", nullable: true },
      { name: "gravatar", label: "Enable Gravatar", kind: "checkbox" },
      {
        name: "tos_url",
        label: "Terms of service URL",
        kind: "text",
        nullable: true,
      },
      {
        name: "code_of_conduct",
        label: "Code of conduct",
        kind: "textarea",
        nullable: true,
      },
    ],
  },
  {
    id: "access-projects",
    label: "Access & projects",
    title: "Access and project policy",
    fields: [
      { name: "anonymous", label: "Allow anonymous access", kind: "checkbox" },
      {
        name: "default_access_disabled",
        label: "Disable access to new projects by default",
        kind: "checkbox",
      },
      {
        name: "allow_user_to_create_home_project",
        label: "Allow users to create home projects",
        kind: "checkbox",
      },
      {
        name: "disallow_group_creation",
        label: "Disallow group creation",
        kind: "checkbox",
      },
      {
        name: "hide_private_options",
        label: "Hide private project options",
        kind: "checkbox",
      },
      {
        name: "unlisted_projects_filter",
        label: "Unlisted projects filter",
        kind: "text",
        nullable: true,
      },
      {
        name: "unlisted_projects_filter_description",
        label: "Unlisted projects filter description",
        kind: "textarea",
        nullable: true,
      },
    ],
  },
  {
    id: "build-cleanup",
    label: "Build & cleanup",
    title: "Builds and cleanup",
    fields: [
      {
        name: "schedulers",
        label: "Enabled scheduler architectures",
        kind: "schedulers",
        help: "Enter one architecture per line. Clear the list to disable all schedulers.",
      },
      {
        name: "enforce_project_keys",
        label: "Enforce project signing keys",
        kind: "checkbox",
      },
      {
        name: "disable_publish_for_branches",
        label: "Disable publishing for branches",
        kind: "checkbox",
      },
      {
        name: "cleanup_empty_projects",
        label: "Clean up empty projects",
        kind: "checkbox",
      },
      {
        name: "cleanup_after_days",
        label: "Cleanup after (days)",
        kind: "number",
        help: "Leave blank to disable age-based cleanup.",
      },
    ],
  },
  {
    id: "services-network",
    label: "Services & network",
    title: "Services and network",
    fields: [
      { name: "obs_url", label: "OBS URL", kind: "text", nullable: true },
      { name: "api_url", label: "API URL", kind: "text", nullable: true },
      {
        name: "download_url",
        label: "Download URL",
        kind: "text",
        nullable: true,
      },
      {
        name: "ymp_url",
        label: "One-click install URL",
        kind: "text",
        nullable: true,
      },
      {
        name: "bugzilla_url",
        label: "Bugzilla URL",
        kind: "text",
        nullable: true,
      },
      {
        name: "default_tracker",
        label: "Default issue tracker",
        kind: "text",
        nullable: true,
      },
      {
        name: "download_on_demand",
        label: "Enable download on demand",
        kind: "checkbox",
      },
      { name: "http_proxy", label: "HTTP proxy", kind: "text", nullable: true },
      {
        name: "no_proxy",
        label: "Proxy exceptions (no_proxy)",
        kind: "text",
        nullable: true,
      },
    ],
  },
  {
    id: "account-policy",
    label: "Account policy",
    fields: [],
  },
];

export function configurationPatch(
  original: Configuration,
  form: FormData,
): Edit {
  const patch: Edit = {};
  for (const { fields } of configurationGroups) {
    for (const field of fields) {
      const { name, kind } = field;
      switch (kind) {
        case "checkbox": {
          const value = form.has(name);
          if (original[name] !== value) patch[name] = value;
          break;
        }
        case "number": {
          const text = form.get(name);
          const value = text === "" ? null : Number(text);
          if ((original[name] ?? null) !== value) patch[name] = value;
          break;
        }
        case "schedulers": {
          const text = String(form.get(name));
          if (text === original.schedulers.join("\n")) break;
          const value = new Set(
            text
              .split("\n")
              .map((arch) => arch.trim())
              .filter(Boolean),
          );
          if (
            value.size !== original.schedulers.length ||
            original.schedulers.some((arch) => !value.has(arch))
          ) {
            patch[name] = [...value];
          }
          break;
        }
        default: {
          const text = String(form.get(name));
          const saved = (original[name] ?? "").replace(/\r\n?/g, "\n");
          // Both an unset value and a stored empty string appear blank in the form.
          if (
            (kind === "textarea" ? saved : saved.replaceAll("\n", "")) !== text
          ) {
            patch[name] = field.nullable && text === "" ? null : text;
          }
        }
      }
    }
  }
  return patch;
}
