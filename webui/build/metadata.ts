import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const versionPattern =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

function workspaceVersion(root: string): string {
  const path = join(root, "Cargo.toml");
  let inWorkspacePackage = false;
  for (const sourceLine of readFileSync(path, "utf8").split(/\r?\n/)) {
    const line = sourceLine.trim();
    if (line.startsWith("[")) {
      if (inWorkspacePackage) break;
      inWorkspacePackage =
        /^\[\s*workspace\s*\.\s*package\s*\]\s*(?:#.*)?$/.test(line);
    } else if (inWorkspacePackage && /^version\s*=/.test(line)) {
      const version = /^version\s*=\s*(["'])([^"']+)\1\s*(?:#.*)?$/.exec(
        line,
      )?.[2];
      if (version && versionPattern.test(version)) return version;
      break;
    }
  }

  throw new Error(`Could not parse [workspace.package] version in ${path}`);
}

function checkoutCommit(root: string): string {
  const env = { ...process.env };
  delete env.GIT_DIR;
  delete env.GIT_WORK_TREE;
  delete env.GIT_COMMON_DIR;
  try {
    const output = execFileSync(
      "git",
      ["rev-parse", "--show-prefix", "HEAD^{commit}"],
      { cwd: root, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    // An empty prefix means this worktree starts at the workspace root.
    // Reject an enclosing checkout rather than reporting its unrelated HEAD.
    const head = /^\r?\n([0-9a-f]{40}|[0-9a-f]{64})\r?\n$/.exec(output)?.[1];
    if (!head) throw new Error("Expected a full HEAD at the workspace root");
    return head.slice(0, 12);
  } catch (cause) {
    throw new Error(
      "Could not determine the workspace Git commit; set OBSR_GIT_COMMIT to the source commit (exactly 12 lowercase ASCII hex digits)",
      { cause },
    );
  }
}

export function readBuildMetadata(root: string, override: string | undefined) {
  const version = workspaceVersion(root);
  if (override !== undefined) {
    if (override.length !== 12 || /[^0-9a-f]/.test(override)) {
      throw new Error(
        "OBSR_GIT_COMMIT must be exactly 12 lowercase ASCII hex digits",
      );
    }
    return { version, commit: override };
  }
  return { version, commit: checkoutCommit(root) };
}
