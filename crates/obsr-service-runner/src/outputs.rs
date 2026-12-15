//! Validate an isolated step's outputs before the controller uploads or installs any file.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use obsr_config::sections::SourceServiceLimits;
use obsr_model::service::{ServicePlan, ServiceProgram, ServiceSelection, ServiceStep};
use obsr_model::types::{FileName, Sha256};
use obsr_storage_client::v1::services::ServiceFailure;
use sha2::{Digest as _, Sha256 as Hasher};

use crate::archive::{ArchiveError, regular_file};

const GENERATED_PREFIX: &str = "_service:";
// Match storage's 255-byte `<32 hex MD5 digits>-<target>` component.
const MAX_TARGET_BYTES: usize = 255 - 33;
const RECOMPRESS_SUFFIXES: &[&str] = &[".gz", ".bz2", ".xz", ".zst"];

/// One verified output, before storage adds this step's program prefix.
#[derive(Debug)]
pub(crate) struct Output {
    /// Canonical name to pass to storage, without this step's prefix.
    pub name: FileName,
    pub size: u64,
    pub sha256: Sha256,
    /// Name in the assembled tree after storage accepts the file.
    pub target: FileName,
    /// Actual local path; recompress can omit `_service:` from a chained output.
    pub path: PathBuf,
}

/// The remaining run budget and the provenance of previously validated outputs.
#[derive(Debug)]
pub(crate) struct Outputs {
    bytes: u64,
    files: usize,
    prior: HashSet<String>,
}

impl Outputs {
    pub(crate) fn new(limits: &SourceServiceLimits) -> Self {
        Self {
            bytes: limits.output_bytes,
            files: usize::from(limits.output_files),
            prior: HashSet::new(),
        }
    }

    /// Remaining bytes and file count for the next step's output transfer.
    pub(crate) fn remaining_limits(&self) -> (u64, usize) {
        (self.bytes, self.files)
    }

    /// Prevalidate every output without touching the output directory or assembled tree.
    ///
    /// Calls follow execution order; earlier successful outputs have been installed in
    /// `tree` by the controller. A rejected step does not consume budget or add provenance.
    pub(crate) fn read_step(
        &mut self,
        output: &Path,
        tree: &Path,
        plan: &ServicePlan,
        step: usize,
    ) -> Result<Vec<Output>, ServiceFailure> {
        let selected = |step: &ServiceStep| ServiceSelection::Server.includes(step.mode);
        let (earlier, current) = plan
            .steps()
            .split_at_checked(step)
            .and_then(|(earlier, rest)| rest.first().map(|step| (earlier, step)))
            .filter(|(_, step)| selected(step))
            .ok_or(ServiceFailure::Policy)?;
        if !fs::symlink_metadata(output)
            .map_err(|_| ServiceFailure::Infrastructure)?
            .is_dir()
        {
            return Err(ServiceFailure::Policy);
        }

        let mut files = Vec::new();
        let (mut remaining_bytes, mut remaining_files) = self.remaining_limits();
        for entry in fs::read_dir(output).map_err(|_| ServiceFailure::Infrastructure)? {
            remaining_files = remaining_files
                .checked_sub(1)
                .ok_or(ServiceFailure::Limit)?;
            let entry = entry.map_err(|_| ServiceFailure::Infrastructure)?;
            let raw = entry
                .file_name()
                .into_string()
                .map_err(|_| ServiceFailure::Policy)?;
            let (name, target) = self.names(raw, current, earlier)?;
            if self.prior.contains(target.as_str()) {
                return Err(ServiceFailure::Policy);
            }
            // `exists()` follows links and would overlook a dangling target symlink.
            match fs::symlink_metadata(tree.join(target.as_str())) {
                Ok(_) => return Err(ServiceFailure::Policy),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(ServiceFailure::Infrastructure),
            }
            let path = entry.path();
            let file = regular_file(&path).map_err(archive_failure)?;
            let size = file
                .metadata()
                .map_err(|_| ServiceFailure::Infrastructure)?
                .len();
            remaining_bytes = remaining_bytes
                .checked_sub(size)
                .ok_or(ServiceFailure::Limit)?;
            files.push(Output {
                name,
                size,
                sha256: sha256(file, size)?,
                target,
                path,
            });
        }

        files.sort_unstable_by(|a, b| a.target.cmp(&b.target));
        if files
            .windows(2)
            .any(|pair| pair[0].target == pair[1].target)
        {
            return Err(ServiceFailure::Policy);
        }
        self.prior
            .extend(files.iter().map(|output| output.target.as_str().to_owned()));
        self.bytes = remaining_bytes;
        self.files = remaining_files;
        Ok(files)
    }

    fn names(
        &self,
        raw: String,
        current: &ServiceStep,
        earlier: &[ServiceStep],
    ) -> Result<(FileName, FileName), ServiceFailure> {
        if raw.contains('\\') || raw.chars().any(char::is_control) {
            return Err(ServiceFailure::Policy);
        }
        let prefixed = raw.strip_prefix(GENERATED_PREFIX);
        let suffix = prefixed.unwrap_or(&raw);
        let leaf = match suffix.rsplit_once(':') {
            Some((chain, leaf)) => {
                // Mirror the storage staging order check. Merely finding the program
                // names in the plan is insufficient: this exact chain must have run.
                let mut earlier = earlier
                    .iter()
                    .rev()
                    .filter(|step| ServiceSelection::Server.includes(step.mode));
                if !chain
                    .split(':')
                    .all(|program| earlier.any(|step| step.name.as_str() == program))
                    || !self.is_prior_output(suffix, chain, leaf, current)
                {
                    return Err(ServiceFailure::Policy);
                }
                leaf
            }
            None if prefixed.is_none() => suffix,
            None => return Err(ServiceFailure::Policy),
        };
        if !allowed_leaf(leaf)
            || GENERATED_PREFIX.len() + current.name.as_str().len() + 1 + suffix.len()
                > MAX_TARGET_BYTES
        {
            return Err(ServiceFailure::Policy);
        }
        let target = format!("{GENERATED_PREFIX}{}:{suffix}", current.name);
        let name = if suffix.contains(':') && prefixed.is_none() {
            format!("{GENERATED_PREFIX}{raw}")
        } else {
            raw
        };
        Ok((
            name.try_into().map_err(|_| ServiceFailure::Policy)?,
            target.try_into().map_err(|_| ServiceFailure::Policy)?,
        ))
    }

    fn is_prior_output(&self, suffix: &str, chain: &str, leaf: &str, step: &ServiceStep) -> bool {
        if step.program() != Some(ServiceProgram::Recompress) {
            return self
                .prior
                .contains(format!("{GENERATED_PREFIX}{suffix}").as_str());
        }

        // The pinned recompress RPM drops `_service:` and replaces the leaf's
        // compression suffix, while set_version writes the original basename.
        let compression = step.params.iter().find(|param| param.name == "compression");
        let extension = match compression.map(|param| param.value.as_str()) {
            Some("gz") => ".gz",
            Some("bz2") => ".bz2",
            Some("xz") => ".xz",
            Some("zstd") => ".zst",
            Some("none") => "",
            _ => return false,
        };
        let Some(stem) = leaf.strip_suffix(extension) else {
            return false;
        };
        // Reverse the script's one-suffix expansion and look up the actual input
        // rather than just authorizing a service name from the plan.
        let mut candidate = format!("{GENERATED_PREFIX}{chain}:{stem}");
        let stem_end = candidate.len();
        if !stem.ends_with(".tgz")
            && !RECOMPRESS_SUFFIXES
                .iter()
                .any(|&suffix| stem.ends_with(suffix))
            && self.prior.contains(candidate.as_str())
        {
            return true;
        }
        for extension in RECOMPRESS_SUFFIXES {
            candidate.truncate(stem_end);
            candidate.push_str(extension);
            if self.prior.contains(candidate.as_str()) {
                return true;
            }
        }
        if stem.ends_with(".tar") {
            candidate.truncate(stem_end - ".tar".len());
            candidate.push_str(".tgz");
            return self.prior.contains(candidate.as_str());
        }
        false
    }
}

fn allowed_leaf(leaf: &str) -> bool {
    !leaf.is_empty()
        && !leaf.starts_with('.')
        && !leaf.starts_with("_service_")
        && !matches!(
            leaf,
            "_link"
                | "_linkerror"
                | "_meta"
                | "_project"
                | "_config"
                | "_service"
                | "_serviceproject"
                | "_serviceerror"
                | "TRAILER!!!"
        )
}

fn archive_failure(error: ArchiveError) -> ServiceFailure {
    match error {
        ArchiveError::Invalid(_) => ServiceFailure::Policy,
        ArchiveError::Io(_) => ServiceFailure::Infrastructure,
        ArchiveError::Limit(_) => ServiceFailure::Limit,
    }
}

fn sha256(mut file: File, size: u64) -> Result<Sha256, ServiceFailure> {
    let mut hasher = Hasher::new();
    let mut buffer = [0; 64 * 1024];
    let mut remaining = size;
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|_| ServiceFailure::Infrastructure)?;
        if n == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(n as u64)
            .ok_or(ServiceFailure::Verification)?;
        hasher.update(&buffer[..n]);
    }
    if remaining != 0 {
        return Err(ServiceFailure::Verification);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(64);
    for &byte in hasher.finalize().iter() {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 15)]));
    }
    Ok(hex.try_into().expect("computed 64-digit lowercase SHA-256"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::{ffi::OsStrExt as _, fs::symlink, net::UnixListener};

    struct Dirs {
        out: PathBuf,
        tree: PathBuf,
        _temp: tempfile::TempDir,
    }

    impl Dirs {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("test workspace");
            let out = dir.path().join("out");
            let tree = dir.path().join("tree");
            fs::create_dir(&out).expect("output dir");
            fs::create_dir_all(tree.join(".old")).expect("assembled tree and old hints");
            Self {
                out,
                tree,
                _temp: dir,
            }
        }

        fn read(
            &self,
            outputs: &mut Outputs,
            plan: &ServicePlan,
            step: usize,
        ) -> Result<Vec<Output>, ServiceFailure> {
            outputs.read_step(&self.out, &self.tree, plan, step)
        }

        fn install(&self, outputs: Vec<Output>) {
            for output in outputs {
                fs::rename(output.path, self.tree.join(output.target.as_str()))
                    .expect("install verified output after acceptance");
            }
        }
    }

    fn plan(steps: &str) -> ServicePlan {
        serde_json::from_str(steps).expect("validated service plan")
    }

    #[test]
    fn shell_metacharacters_stay_inert_and_same_size_files_have_different_digests() {
        let dirs = Dirs::new();
        let mut outputs = Outputs::new(&SourceServiceLimits::default());
        let plan = plan(r#"[{"name":"set_version"}]"#);
        let name = "-n '$(touch sentinel)' [a]; `echo`.txt";
        fs::write(dirs.out.join(name), b"abc").expect("literal filename");
        fs::write(dirs.out.join("same-size.txt"), b"abd").expect("distinct output");

        let results = dirs.read(&mut outputs, &plan, 0).expect("valid outputs");
        assert_eq!(results[0].name.as_str(), name);
        assert_eq!(results[0].path, dirs.out.join(name));
        assert_eq!(
            results[0].target.as_str(),
            format!("_service:set_version:{name}")
        );
        assert_eq!(results[0].size, results[1].size);
        assert_eq!(
            results[0].sha256.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(results[0].sha256, results[1].sha256);
        assert!(!dirs.tree.join(results[0].target.as_str()).exists());
    }

    #[test]
    fn target_must_fit_storage_after_prefix_and_md5_overhead() {
        let dirs = Dirs::new();
        let mut outputs = Outputs::new(&SourceServiceLimits::default());
        let plan = plan(r#"[{"name":"set_version"}]"#);
        let too_long = dirs.out.join(format!("{}ab", "é".repeat(100)));
        fs::write(&too_long, b"bytes").expect("valid physical filename");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 0).unwrap_err(),
            ServiceFailure::Policy
        );
        let at_limit = dirs.out.join(format!("{}a", "é".repeat(100)));
        fs::rename(too_long, at_limit).expect("adjust size by one byte");
        let results = dirs
            .read(&mut outputs, &plan, 0)
            .expect("target fits storage");
        assert_eq!(results[0].target.as_str().len(), 222);
    }

    #[test]
    fn rejects_reserved_names_links_special_files_and_existing_destinations() {
        let dirs = Dirs::new();
        let limits = SourceServiceLimits::default();
        let mut outputs = Outputs::new(&limits);
        let plan = plan(r#"[{"name":"set_version"}]"#);
        for name in [
            OsStr::new("_link"),
            OsStr::new("_service_error"),
            OsStr::new("_serviceerror"),
            OsStr::new("_service:"),
            OsStr::new(":input"),
            OsStr::new("TRAILER!!!"),
            OsStr::new(".hidden"),
            OsStr::new("control-\u{1f}-character"),
            OsStr::new(r"nested\file"),
            OsStr::from_bytes(b"no-utf8-\xff"),
        ] {
            let path = dirs.out.join(name);
            fs::write(&path, b"bad name").expect("write test output");
            assert_eq!(
                dirs.read(&mut outputs, &plan, 0).unwrap_err(),
                ServiceFailure::Policy
            );
            fs::remove_file(path).expect("remove test output");
        }

        let original = dirs.tree.join("_service:set_version:original");
        let clash = dirs.out.join("original");
        fs::write(&original, b"keep this").expect("original input");
        fs::write(&clash, b"do not install").expect("conflicting output");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 0).unwrap_err(),
            ServiceFailure::Policy
        );
        assert_eq!(
            fs::read(&original).expect("unchanged original"),
            b"keep this"
        );
        fs::remove_file(clash).expect("remove test output");

        let invalid = dirs.out.join("entry");
        symlink(&original, &invalid).expect("test symlink");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 0).unwrap_err(),
            ServiceFailure::Policy
        );
        fs::remove_file(&invalid).expect("remove symlink");
        fs::hard_link(&original, &invalid).expect("test hard link");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 0).unwrap_err(),
            ServiceFailure::Policy
        );
        fs::remove_file(&invalid).expect("remove hard link");
        fs::create_dir(&invalid).expect("test directory");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 0).unwrap_err(),
            ServiceFailure::Policy
        );
        fs::remove_dir(&invalid).expect("remove test directory");
        let _socket = UnixListener::bind(&invalid).expect("test special file");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 0).unwrap_err(),
            ServiceFailure::Policy
        );
        assert_eq!(
            outputs.remaining_limits(),
            (limits.output_bytes, usize::from(limits.output_files))
        );
    }

    #[test]
    fn recompress_normalizes_only_an_actual_earlier_output_not_old_or_forged_names() {
        let dirs = Dirs::new();
        let mut outputs = Outputs::new(&SourceServiceLimits::default());
        let plan = plan(
            r#"[{"name":"download_files"},
                {"name":"set_version","mode":"manual"},
                {"name":"recompress","params":[{"name":"file","value":"_service:download_files:release.tgz"},{"name":"compression","value":"zstd"}]},
                {"name":"recompress","params":[{"name":"file","value":"_service:recompress:download_files:release.tar.zst"},{"name":"compression","value":"xz"}]}]"#,
        );
        let old = dirs.tree.join(".old/_service:download_files:stale.tgz");
        fs::write(&old, b"old hint").expect("previous run result");
        fs::write(dirs.out.join("release.tgz"), b"source bytes").expect("first output");
        dirs.install(dirs.read(&mut outputs, &plan, 0).expect("first step"));

        for name in [
            "download_files:stale.tar.zst",
            "download_files:release.zst",
            "download_files:release.tar.gz",
            "set_version:release.tar.zst",
            "recompress:release.tar.zst",
            "download_files:download_files:release.tar.zst",
            "_service:download_files:_link",
        ] {
            let path = dirs.out.join(name);
            fs::write(&path, b"not derived").expect("test output");
            assert_eq!(
                dirs.read(&mut outputs, &plan, 2).unwrap_err(),
                ServiceFailure::Policy,
                "{name}"
            );
            fs::remove_file(path).expect("remove test output");
        }

        let raw = dirs.out.join("download_files:release.tar.zst");
        fs::write(&raw, b"recompressed").expect("upstream output spelling");
        let results = dirs
            .read(&mut outputs, &plan, 2)
            .expect("authentic transformed leaf");
        assert_eq!(
            results[0].name.as_str(),
            "_service:download_files:release.tar.zst"
        );
        assert_eq!(
            results[0].target.as_str(),
            "_service:recompress:download_files:release.tar.zst"
        );
        assert_eq!(results[0].path, raw);
        dirs.install(results);

        for name in [
            "_service:download_files:recompress:release.tar.xz",
            "_service:recompress:release.tar.xz",
        ] {
            let path = dirs.out.join(name);
            fs::write(&path, b"not derived").expect("test output");
            assert_eq!(
                dirs.read(&mut outputs, &plan, 3).unwrap_err(),
                ServiceFailure::Policy,
                "{name}"
            );
            fs::remove_file(path).expect("remove test output");
        }
        let nested = "recompress:download_files:release.tar.xz";
        fs::write(dirs.out.join(nested), b"recompressed again").expect("next step output");
        let results = dirs
            .read(&mut outputs, &plan, 3)
            .expect("authentic nested chain");
        assert_eq!(
            results[0].name.as_str(),
            "_service:recompress:download_files:release.tar.xz"
        );
        assert_eq!(
            results[0].target.as_str(),
            "_service:recompress:recompress:download_files:release.tar.xz"
        );
        assert_eq!(fs::read(old).expect("unchanged old hints"), b"old hint");
    }

    #[test]
    fn duplicate_normalized_names_do_not_consume_budget_or_publish_outputs() {
        let dirs = Dirs::new();
        let mut outputs = Outputs::new(&SourceServiceLimits::default());
        let plan = plan(r#"[{"name":"download_files"},{"name":"set_version"}]"#);
        fs::write(dirs.out.join("package.spec"), b"initial").expect("initial file");
        dirs.install(dirs.read(&mut outputs, &plan, 0).expect("first step"));
        let before = outputs.remaining_limits();
        let prefixed = dirs.out.join("_service:download_files:package.spec");
        let stripped = dirs.out.join("download_files:package.spec");
        fs::write(&prefixed, b"one form").expect("canonical spelling");
        fs::write(&stripped, b"other form").expect("stripped spelling");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 1).unwrap_err(),
            ServiceFailure::Policy
        );
        assert_eq!(outputs.remaining_limits(), before);
        assert!(
            !dirs
                .tree
                .join("_service:set_version:download_files:package.spec")
                .exists()
        );
        assert_eq!(
            fs::read(stripped).expect("retained raw result"),
            b"other form"
        );
        assert_eq!(
            fs::read(prefixed).expect("retained canonical result"),
            b"one form"
        );
    }

    #[test]
    fn limits_accumulate_across_steps_and_empty_files_still_count() {
        let dirs = Dirs::new();
        let mut limits = SourceServiceLimits::default();
        limits.output_bytes = 5;
        limits.output_files = 2;
        let mut outputs = Outputs::new(&limits);
        let plan =
            plan(r#"[{"name":"download_files"},{"name":"set_version"},{"name":"set_version"}]"#);

        fs::write(dirs.out.join("first"), b"1234").expect("first file");
        dirs.install(dirs.read(&mut outputs, &plan, 0).expect("first step"));
        let second = dirs.out.join("second");
        fs::write(&second, b"12").expect("aggregate byte overflow");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 1).unwrap_err(),
            ServiceFailure::Limit
        );
        assert_eq!(outputs.remaining_limits(), (1, 1));

        fs::write(&second, b"1").expect("exactly the remaining byte");
        dirs.install(dirs.read(&mut outputs, &plan, 1).expect("second step"));
        assert_eq!(outputs.remaining_limits(), (0, 0));
        fs::write(dirs.out.join("empty"), []).expect("empty output still needs a file slot");
        assert_eq!(
            dirs.read(&mut outputs, &plan, 2).unwrap_err(),
            ServiceFailure::Limit
        );
    }
}
