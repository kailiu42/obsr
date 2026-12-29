import { queryClient, sessionOptions } from "./client";
import { keys } from "./keys";
import { ProblemError } from "./problem";

const messages = new Map([
  [
    "signing_key_conflict",
    "The signing key changed. Check the current key before trying again.",
  ],
  [
    "signing_service_unavailable",
    "The signing service is unavailable. Try again later.",
  ],
  [
    "repo_dependency",
    "Another repository depends on this project. Remove its references before deleting.",
  ],
  [
    "delete_error",
    "Another package has a development reference to this resource. Remove the reference before deleting.",
  ],
  [
    "create_project_no_permission",
    "You do not have permission to create this project. Ask a project maintainer for access.",
  ],
  ["project_exists", "This project already exists. Choose another name."],
  ["package_exists", "This package already exists. Choose another name."],
  [
    "stale_revision",
    "Someone committed a newer revision. Copy your changes before reloading the latest revision.",
  ],
  [
    "upload_pending",
    "There are pending source changes. Commit or discard them with the OBSR Rust CLI (osc), then try again.",
  ],
  [
    "missing_file_content",
    "Uploaded content is missing. Upload the files again.",
  ],
  ["unknown_file", "This file no longer exists. Check the latest revision."],
  ["empty_commit", "No source changes to commit."],
  ["duplicate_file", "Each file name must be unique. Remove duplicate files."],
  ["file_read_only", "This file is read-only. Choose a different file."],
  [
    "scmsync_read_only",
    "This source is managed by Git. Make changes in the Git repository.",
  ],
  ["too_many_files", "Too many files. Commit fewer files at a time."],
  [
    "unknown_repository",
    "Repository not found. Check the project repositories.",
  ],
  ["unknown_arch", "Unknown architecture. Check the repository architectures."],
  ["unknown_package", "Package not found. Check the project’s package list."],
  [
    "resource_policy_forbidden",
    "Only site administrators can relax isolation or change the worker pool or resource caps.",
  ],
]);

export function problemMessage(error: unknown): string {
  if (!(error instanceof ProblemError))
    return error instanceof Error
      ? error.message
      : "Request failed. Check your connection.";
  const message = messages.get(error.code);
  if (message) return message;
  switch (error.status) {
    case 401:
      return "Sign in again to continue.";
    case 403:
      return "You do not have permission to perform this action. Ask a maintainer for access.";
    case 412:
      return "The project has changed. Reload the latest repositories before saving.";
    case 413:
      return "The upload is too large. Choose a smaller file.";
    case 428:
      return "A metadata version is required. Reload the latest version before saving.";
    case 503:
      return "The service is temporarily unavailable. Try again later.";
    default:
      return error.detail ?? error.message;
  }
}

export function invalidatePermissions(
  error: unknown,
  project?: string,
  pkg?: string,
) {
  if (
    !(error instanceof ProblemError) ||
    (error.status !== 401 && error.status !== 403)
  )
    return;
  if (!project) {
    void queryClient.invalidateQueries({ queryKey: sessionOptions.queryKey });
    return;
  }
  void queryClient.invalidateQueries({ queryKey: keys.project(project) });
  if (pkg)
    void queryClient.invalidateQueries({
      queryKey: keys.package(project, pkg),
    });
}
