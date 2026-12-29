use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    ffi::OsStr,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::Value;

#[cfg(not(test))]
use std::{env, process::ExitCode};

const COMMIT_ENV: &str = "OBSR_GIT_COMMIT";
const COMMIT_WIDTH: usize = 12;

type BuildResult<T> = Result<T, Box<dyn Error>>;
type Inputs = BTreeSet<PathBuf>;

#[cfg(not(test))]
pub(crate) fn main() -> ExitCode {
    println!("cargo:rerun-if-env-changed={COMMIT_ENV}");
    match run() {
        Ok(inputs) => {
            for path in inputs {
                println!("cargo:rerun-if-changed={}", path.display());
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error generating OBSR component metadata: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(test))]
fn run() -> BuildResult<Inputs> {
    Build {
        cargo: &env::var_os("CARGO").ok_or("Cargo did not set CARGO")?,
        manifest_dir: Path::new(
            &env::var_os("CARGO_MANIFEST_DIR").ok_or("Cargo did not set CARGO_MANIFEST_DIR")?,
        ),
        out_dir: Path::new(&env::var_os("OUT_DIR").ok_or("Cargo did not set OUT_DIR")?),
        target: &env::var("TARGET")?,
        commit_override: env::var_os(COMMIT_ENV).as_deref(),
    }
    .generate(|feature| env::var_os(cargo_feature_env(feature)).is_some())
}

fn cargo_feature_env(feature: &str) -> String {
    format!(
        "CARGO_FEATURE_{}",
        feature.replace('-', "_").to_ascii_uppercase()
    )
}

struct Build<'a> {
    cargo: &'a OsStr,
    manifest_dir: &'a Path,
    out_dir: &'a Path,
    target: &'a str,
    commit_override: Option<&'a OsStr>,
}

impl Build<'_> {
    fn generate(&self, feature_enabled: impl Fn(&str) -> bool) -> BuildResult<Inputs> {
        let manifest = self.manifest_dir.canonicalize()?.join("Cargo.toml");
        let cargo = || {
            let mut command = Command::new(self.cargo);
            command.current_dir(self.manifest_dir);
            command
        };
        let metadata = command_output(
            cargo()
                .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
                .arg("--manifest-path")
                .arg(&manifest),
        )?;
        let metadata: Value = serde_json::from_slice(&metadata)?;
        let root = Path::new(string(&metadata, "workspace_root")?);
        let member_ids = array(&metadata, "workspace_members")?;
        let mut inputs = BTreeSet::from([root.join("Cargo.toml"), root.join("Cargo.lock")]);
        let mut members = BTreeMap::new();
        let mut component = None;

        for package in array(&metadata, "packages")? {
            if !member_ids.contains(&package["id"]) {
                continue;
            }
            let name = string(package, "name")?;
            let version = string(package, "version")?;
            let path = Path::new(string(package, "manifest_path")?);
            inputs.insert(path.to_owned());
            if name.starts_with("obsr-") {
                members.insert(name, (version, path));
            }
            if path == manifest.as_path() {
                component = Some((name, version, package));
            }
        }

        let (name, version, package) = component.ok_or("component is not a workspace member")?;
        let mut source = String::new();
        if matches!(name, "obsr-api" | "obsr-dispatcher") {
            writeln!(source, "pub(crate) const WORKSPACE_CRATES: &[&str] = &[")?;
            for name in members.keys() {
                writeln!(source, "    {name:?},")?;
            }
            source.push_str("];\n");
        }
        if name != "obsr-dispatcher" {
            let commit = commit(root, self.commit_override, &mut inputs)?;
            let features = package["features"]
                .as_object()
                .ok_or("Cargo metadata did not contain package features")?
                .keys()
                .map(String::as_str)
                .filter(|feature| feature_enabled(feature))
                .collect::<Vec<_>>()
                .join(",");

            // `metadata` alone resolves features across the workspace. `tree` resolves
            // the selected component without the workspace's unrelated and dev features.
            let mut tree = cargo();
            tree.args([
                "tree",
                "--locked",
                "--color",
                "never",
                "--edges",
                "normal,no-proc-macro",
                "--prefix",
                "none",
                "--no-default-features",
            ])
            .arg("--manifest-path")
            .arg(&manifest)
            .args(["--package", name, "--target", self.target]);
            if !features.is_empty() {
                tree.args(["--features", &features]);
            }
            let tree = command_output(&mut tree)?;
            let mut crates = BTreeMap::new();
            for (dep_name, dep_version, dep_dir) in
                std::str::from_utf8(&tree)?.lines().filter_map(path_package)
            {
                let path = dep_dir.join("Cargo.toml");
                if dep_name != name && members.get(dep_name) == Some(&(dep_version, path.as_path()))
                {
                    crates.insert(dep_name, dep_version);
                }
                inputs.insert(path);
            }

            writeln!(
                source,
                "/// The component package version.\npub const VERSION: &str = {version:?};"
            )?;
            writeln!(
                source,
                "/// The first twelve lowercase hexadecimal digits of the source commit.\n\
                 pub const GIT_COMMIT: &str = {commit:?};"
            )?;
            writeln!(
                source,
                "/// The component's internal normal dependencies, sorted by package name.\n\
                 pub const CRATES: &[(&str, &str)] = &["
            )?;
            for (name, version) in crates {
                writeln!(source, "    ({name:?}, {version:?}),")?;
            }
            source.push_str("];\n");
        }
        fs::write(self.out_dir.join("component.rs"), source)?;
        Ok(inputs)
    }
}

fn string<'a>(value: &'a Value, key: &str) -> BuildResult<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("missing string {key:?} in Cargo metadata").into())
}

fn array<'a>(value: &'a Value, key: &str) -> BuildResult<&'a [Value]> {
    value[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing array {key:?} in Cargo metadata").into())
}

// Cargo's default package rendering gives path packages an absolute source path,
// including when a dependency is renamed. Registry/Git packages don't match it.
fn path_package(line: &str) -> Option<(&str, &str, &Path)> {
    let line = line.strip_suffix(" (*)").unwrap_or(line);
    let (package, path) = line.split_once(" (")?;
    let (name, version) = package.split_once(" v")?;
    let path = Path::new(path.strip_suffix(')')?);
    path.is_absolute().then_some((name, version, path))
}

fn checked_output(command: &Command, output: Output) -> BuildResult<Vec<u8>> {
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(format!(
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )
    .into())
}

fn command_output(command: &mut Command) -> BuildResult<Vec<u8>> {
    let output = command
        .output()
        .map_err(|error| format!("could not run {command:?}: {error}"))?;
    checked_output(command, output)
}

fn normalize_commit(commit: &str) -> Option<String> {
    (matches!(commit.len(), COMMIT_WIDTH | 40 | 64)
        && commit.bytes().all(|byte| byte.is_ascii_hexdigit()))
    .then(|| commit[..COMMIT_WIDTH].to_ascii_lowercase())
}

fn commit(root: &Path, override_value: Option<&OsStr>, inputs: &mut Inputs) -> BuildResult<String> {
    if let Some(value) = override_value {
        return value.to_str().and_then(normalize_commit).ok_or_else(|| {
            format!("{COMMIT_ENV} must be exactly 12, 40, or 64 hexadecimal characters").into()
        });
    }
    checkout_commit(root, inputs).map_err(|error| {
        format!(
            "could not determine the workspace Git commit: {error}; set {COMMIT_ENV} to the source commit (12, 40, or 64 hexadecimal characters)"
        )
        .into()
    })
}

fn git(root: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR");
    command
}

fn git_text(root: &Path, arguments: &[&str]) -> BuildResult<String> {
    let bytes = command_output(git(root).args(arguments))?;
    Ok(String::from_utf8(bytes)?
        .trim_end_matches(['\r', '\n'])
        .to_owned())
}

fn git_path(root: &Path, name: &str) -> BuildResult<PathBuf> {
    Ok(PathBuf::from(git_text(
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", name],
    )?))
}

fn checkout_commit(root: &Path, inputs: &mut Inputs) -> BuildResult<String> {
    let worktree = PathBuf::from(git_text(root, &["rev-parse", "--show-toplevel"])?);
    if worktree.canonicalize()? != root.canonicalize()? {
        return Err("the Git worktree does not contain the workspace at its root".into());
    }
    let head = git_text(root, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let commit = normalize_commit(&head).ok_or("Git returned an invalid HEAD commit")?;
    let dot_git = root.join(".git");
    if dot_git.is_file() {
        inputs.insert(dot_git);
    }
    let head_path = git_path(root, "HEAD")?;
    let common_dir = head_path.with_file_name("commondir");
    if common_dir.is_file() {
        inputs.insert(common_dir);
    }
    inputs.insert(head_path);

    let mut reference = "HEAD".to_owned();
    loop {
        let mut command = git(root);
        command.args(["symbolic-ref", "--quiet", "--no-recurse", &reference]);
        let output = command.output()?;
        if output.status.code() == Some(1) {
            break; // Detached HEAD or the final ref.
        }
        reference = String::from_utf8(checked_output(&command, output)?)?
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        let mut path = git_path(root, &reference)?;
        // A packed ref can become loose again. Watch its containing directory
        // until the loose file exists; a permanently missing file stays dirty.
        while !path.exists() && path.pop() {}
        inputs.insert(path);
    }

    let packed = git_path(root, "packed-refs")?;
    if packed.is_file() {
        inputs.insert(packed);
    }
    Ok(commit)
}

#[cfg(test)]
#[path = "component_tests.rs"]
mod tests;
