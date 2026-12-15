use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use axum::body::Body;
use axum::http::StatusCode;
use futures_util::StreamExt as _;
use obsr_config::sections::SourceServiceLimits;
use obsr_db::source::revisions::TreeEntry;
use obsr_db::source::services::{ServiceError, check_attempt};
use obsr_filestore::tree::TreeUsage;
use obsr_filestore::{ObjectInfo, ObjectWriter, StoreError, VolumePath};
use obsr_model::service::{ServicePlan, ServiceSelection};
use obsr_model::types::FileName;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::services::ServiceOutputFile;
use tokio::sync::{Mutex as Gate, MutexGuard};

use super::{Key, bad_request, conflict};
use crate::srcstore::SrcstoreState;
use crate::srcstore::routes::{lower_hex, store_error};
use crate::srcstore::state::database_error;

const MAX_OWNER_BYTES: u64 = 1024;
static ROOT: LazyLock<VolumePath> = LazyLock::new(|| {
    "service-staging"
        .parse()
        .expect("valid service staging root")
});
type StageKey = (i64, Key);
static GATES: LazyLock<Mutex<HashMap<StageKey, Weak<Gate<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) struct Stage<'a> {
    state: &'a SrcstoreState,
    key: StageKey,
    gate: Arc<Gate<()>>,
    root: VolumePath,
}

impl<'a> Stage<'a> {
    pub(super) fn new(state: &'a SrcstoreState, attempt: Key) -> Self {
        let key = (state.shard().id.0, attempt);
        let mut gates = GATES
            .lock()
            .expect("source service staging gate map poisoned");
        let gate = gates.get(&key).and_then(Weak::upgrade).unwrap_or_else(|| {
            let gate = Arc::new(Gate::new(()));
            gates.insert(key, Arc::downgrade(&gate));
            gate
        });
        let root = ROOT
            .join(&label(attempt))
            .expect("numeric service attempt path");
        Self {
            state,
            key,
            gate,
            root,
        }
    }

    pub(super) async fn lock(&self) -> MutexGuard<'_, ()> {
        self.gate.lock().await
    }

    fn files(&self) -> VolumePath {
        self.root
            .join("files")
            .expect("valid service files directory")
    }

    fn owner(&self) -> VolumePath {
        self.root.join("owner").expect("valid service owner path")
    }

    pub(super) async fn upload(
        &self,
        owner: &str,
        target: FileName,
        step: usize,
        name: FileName,
        writer: ObjectWriter,
    ) -> Result<ServiceOutputFile, ApiError> {
        let volume = self.state.volume();
        let limits = self.state.policy().limits();
        let dir = self.files();
        let dest = dir.join(target.as_str()).map_err(store_error)?;
        match volume.list_tree(&dest, 1).await {
            Ok(files) if !files.is_empty() => return Err(conflict()),
            Ok(_) | Err(StoreError::NotFound) => {}
            Err(error) => return Err(store_error(error)),
        }
        let (usage, needs_owner) = match volume
            .tree_usage(&dir, usize::from(limits.output_files))
            .await
        {
            Ok(usage) => (usage, false),
            Err(StoreError::NotFound) => (TreeUsage::default(), true),
            Err(StoreError::ObjectTooLarge) => return Err(limit()),
            Err(error) => return Err(store_error(error)),
        };
        let info = writer.info();
        if usage.files >= usize::from(limits.output_files)
            || info.size > limits.output_bytes.saturating_sub(usage.bytes)
        {
            return Err(limit());
        }
        if needs_owner {
            if owner.len() as u64 > MAX_OWNER_BYTES {
                return Err(bad_request("source service identity is too long"));
            }
            let mut identity = volume.writer().await.map_err(store_error)?;
            identity
                .write_chunk(owner.as_bytes())
                .await
                .map_err(store_error)?;
            identity
                .commit_replace(&self.owner())
                .await
                .map_err(store_error)?;
        }
        writer
            .commit_content_addressed(&step_dir(&dest, step), target.as_str())
            .await
            .map_err(store_error)?;
        Ok(ServiceOutputFile {
            step,
            name,
            size: info.size,
            md5: lower_hex(&info.md5).try_into().expect("computed MD5"),
            sha256: lower_hex(&info.sha256)
                .try_into()
                .expect("computed SHA-256"),
        })
    }

    pub(super) async fn promote(
        &self,
        package: &VolumePath,
        outputs: &Outputs,
    ) -> Result<(), ApiError> {
        let volume = self.state.volume();
        let dir = self.files();
        let actual = match volume.list_tree(&dir, outputs.0.len()).await {
            Ok(actual) => actual,
            Err(StoreError::NotFound) if outputs.0.is_empty() => return Ok(()),
            Err(StoreError::NotFound | StoreError::ObjectTooLarge) => return Err(conflict()),
            Err(error) => return Err(store_error(error)),
        };
        if actual.len() != outputs.0.len() {
            return Err(conflict());
        }
        // `list_tree` orders full relative paths. The directory separator
        // participates in ordering, so compare sets of full paths rather than
        // ordering by final basename alone (`foo/bar` and `foo.txt/bar`).
        let mut expected = Vec::with_capacity(outputs.0.len());
        for output in &outputs.0 {
            let target = output.target.as_str();
            expected.push(format!(
                "{target}/{}/{}-{target}",
                output.file.step, output.file.md5
            ));
        }
        expected.sort_unstable();
        if actual != expected {
            return Err(conflict());
        }
        for output in &outputs.0 {
            let name = output.target.as_str();
            let target = dir.join(name).map_err(store_error)?;
            let source = step_dir(&target, output.file.step);
            volume
                .link_content_addressed(&source, package, name, output.info())
                .await
                .map_err(|error| match error {
                    StoreError::Collision | StoreError::NotFound => conflict(),
                    error => store_error(error),
                })?;
        }
        Ok(())
    }

    pub(super) async fn discard(&self) {
        if let Err(error) = self.state.volume().remove_tree(&self.root).await {
            tracing::warn!(%error, "could not retire source service staging");
        }
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        let mut gates = GATES
            .lock()
            .expect("source service staging gate map poisoned");
        if Arc::strong_count(&self.gate) == 1 {
            gates.remove(&self.key);
        }
    }
}

/// Remove abandoned staged bytes without dropping an exact live attempt's
/// outputs, including after a crash between volume promotion and settlement.
pub(in crate::srcstore) async fn recover_staging(state: &SrcstoreState) -> Result<(), ApiError> {
    let volume = state.volume();
    let dirs = match volume.list_directories(&ROOT).await {
        Ok(dirs) => dirs,
        Err(StoreError::NotFound) => return Ok(()),
        Err(error) => return Err(store_error(error)),
    };
    for dir in dirs {
        let Some(key) = parse_label(&dir.name) else {
            volume
                .remove_tree(&ROOT.join(&dir.name).map_err(store_error)?)
                .await
                .map_err(store_error)?;
            continue;
        };
        let stage = Stage::new(state, key);
        // HTTP publication and cleanup must not remove each other's files.
        let Ok(_guard) = stage.gate.try_lock() else {
            continue;
        };
        let owner = match volume.open_object(&stage.owner()).await {
            Ok(reader) if reader.len() <= MAX_OWNER_BYTES => {
                let len = reader.len();
                let mut bytes = Vec::with_capacity(len as usize);
                let mut chunks = reader.range(0, len).await.map_err(store_error)?;
                while let Some(chunk) = chunks.next().await {
                    bytes.extend_from_slice(&chunk.map_err(|error| store_error(error.into()))?);
                }
                String::from_utf8(bytes).ok()
            }
            Ok(_) | Err(StoreError::NotFound) => None,
            Err(error) => return Err(store_error(error)),
        };
        let live = if let Some(owner) = owner {
            let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
            match check_attempt(&mut conn, key.identity(&owner)).await {
                Ok(checked) => checked.src_shard_id == state.shard().id.0,
                Err(ServiceError::LeaseLost) => false,
                Err(error) => return Err(database_error(error)),
            }
        } else {
            false
        };
        if !live {
            volume.remove_tree(&stage.root).await.map_err(store_error)?;
        }
    }
    Ok(())
}

fn label(key: Key) -> String {
    format!("{}.{}.{}", key.run, key.task, key.attempt)
}

fn step_dir(target: &VolumePath, step: usize) -> VolumePath {
    target
        .join(&step.to_string())
        .expect("numeric service step directory")
}

fn parse_label(name: &str) -> Option<Key> {
    let (run, rest) = name.split_once('.')?;
    let (task, attempt) = rest.split_once('.')?;
    let key = Key::new(
        run.parse::<i64>().ok()?.try_into().ok()?,
        task.parse().ok()?,
        attempt.parse().ok()?,
    )?;
    (label(key) == name).then_some(key)
}

pub(super) async fn write_body(
    writer: &mut ObjectWriter,
    body: Body,
    mut remaining: u64,
) -> Result<(), ApiError> {
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let bytes =
            chunk.map_err(|_| bad_request("source service upload body could not be read"))?;
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(limit)?;
        writer.write_bytes(bytes).await.map_err(store_error)?;
    }
    Ok(())
}

pub(super) fn target(
    plan: &ServicePlan,
    step: usize,
    name: &FileName,
) -> Result<FileName, ApiError> {
    let selected = |mode| ServiceSelection::Server.includes(mode);
    let (step, earlier) = plan
        .steps()
        .split_at_checked(step)
        .and_then(|(earlier, rest)| rest.first().map(|step| (step, earlier)))
        .filter(|(step, _)| selected(step.mode))
        .ok_or_else(|| bad_request("output step is not a selected source service"))?;
    let raw = name.as_str();
    // A later service can modify an already-generated file. OBS removes
    // the old `_service:` introducer before appending the previous chain.
    let suffix = if raw.contains(':') {
        let chain = raw
            .strip_prefix("_service:")
            .ok_or_else(|| bad_request("invalid source service output prefix"))?;
        let (prefixes, _) = chain
            .rsplit_once(':')
            .ok_or_else(|| bad_request("invalid source service output prefix"))?;
        let mut preceding = earlier.iter().rev().filter(|step| selected(step.mode));
        if !prefixes
            .split(':')
            .all(|prefix| preceding.any(|step| step.name.as_str() == prefix))
        {
            return Err(bad_request("invalid source service output prefix"));
        }
        chain
    } else {
        raw
    };
    let leaf = suffix
        .rsplit(':')
        .next()
        .expect("split returns at least one component");
    if matches!(
        leaf,
        "_link"
            | "_linkerror"
            | "_meta"
            | "_project"
            | "_config"
            | "_service"
            | "_serviceproject"
            | "TRAILER!!!"
    ) || super::is_generated(leaf)
        || leaf.starts_with('.')
        || leaf.is_empty()
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(bad_request("source service output name is reserved"));
    }
    let target = format!("_service:{}:{suffix}", step.name);
    VolumePath::validate_content_addressed_name(&target)
        .map_err(|_| bad_request("source service output name is too long"))?;
    Ok(target.try_into().expect("validated service output name"))
}

pub(super) struct Outputs(Vec<Output>);

struct Output {
    target: FileName,
    file: ServiceOutputFile,
}

impl Outputs {
    pub(super) fn new(
        plan: &ServicePlan,
        limits: &SourceServiceLimits,
        files: Vec<ServiceOutputFile>,
    ) -> Result<Self, ApiError> {
        if files.len() > usize::from(limits.output_files) {
            return Err(limit());
        }
        let mut outputs = Vec::with_capacity(files.len());
        let mut remaining = limits.output_bytes;
        for file in files {
            remaining = remaining.checked_sub(file.size).ok_or_else(limit)?;
            outputs.push(Output {
                target: target(plan, file.step, &file.name)?,
                file,
            });
        }
        outputs.sort_unstable_by(|a, b| a.target.cmp(&b.target));
        if outputs
            .windows(2)
            .any(|pair| pair[0].target == pair[1].target)
        {
            return Err(conflict());
        }
        Ok(Self(outputs))
    }

    pub(super) fn into_entries(self) -> impl Iterator<Item = TreeEntry> {
        self.0
            .into_iter()
            .map(|Output { target, file }| TreeEntry::File {
                name: target,
                md5: file.md5,
                sha256: file.sha256,
                size: file.size,
            })
    }
}

impl Output {
    fn info(&self) -> ObjectInfo {
        let md5 = u128::from_str_radix(self.file.md5.as_str(), 16)
            .expect("model MD5 is exactly 32 hex digits");
        let sha256 = self.file.sha256.as_str();
        ObjectInfo {
            md5: md5.to_be_bytes(),
            sha256: std::array::from_fn(|i| {
                u8::from_str_radix(&sha256[2 * i..2 * i + 2], 16)
                    .expect("model SHA-256 is exactly 64 hex digits")
            }),
            size: self.file.size,
        }
    }
}

fn limit() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "service_output_limit",
        "source service output exceeds the configured limit",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_name_cannot_smuggle_another_service_or_control_file() {
        let plan: ServicePlan = serde_json::from_str(
            r#"[{"name":"set_version","params":[{"name":"version","value":"1"}]}]"#,
        )
        .expect("valid service program");
        for name in [
            "_link",
            "_meta",
            "_service:error:file",
            "_serviceerror",
            r"nested\file",
        ] {
            assert!(
                target(&plan, 0, &name.parse().expect("source basename")).is_err(),
                "{name}"
            );
        }
        assert_eq!(
            target(&plan, 0, &"_multibuild".parse().expect("flavor filename"))
                .expect("permitted flavor definition")
                .as_str(),
            "_service:set_version:_multibuild",
        );
    }

    #[test]
    fn different_steps_with_same_program_cannot_claim_one_result_twice() {
        let plan: ServicePlan = serde_json::from_str(
            r#"[{"name":"set_version","params":[{"name":"version","value":"1"}]},
                {"name":"set_version","params":[{"name":"version","value":"2"}]}]"#,
        )
        .expect("valid repeated program");
        let files = (0..2)
            .map(|step| ServiceOutputFile {
                step,
                name: "version.txt".parse().expect("valid filename"),
                size: 0,
                md5: "d41d8cd98f00b204e9800998ecf8427e"
                    .parse()
                    .expect("empty MD5"),
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .parse()
                    .expect("empty SHA-256"),
            })
            .collect();
        assert!(Outputs::new(&plan, &SourceServiceLimits::default(), files).is_err());
    }

    #[test]
    fn chained_names_require_earlier_selected_programs_and_a_safe_final_name() {
        let plan: ServicePlan = serde_json::from_str(
            r#"[{"name":"download_files"},{"name":"recompress","mode":"manual","params":[{"name":"file","value":"*.gz"},{"name":"compression","value":"xz"}]},{"name":"set_version"}]"#,
        )
        .expect("valid service programs");
        let output =
            |step, name: &str| target(&plan, step, &name.parse().expect("source basename"));
        assert_eq!(
            output(2, "_service:download_files:input.spec")
                .expect("earlier selected step")
                .as_str(),
            "_service:set_version:download_files:input.spec",
        );
        for name in [
            "_service:download_files:_link",
            "_service:download_files:_service_error",
            "_service:recompress:input.spec",
            "_service:download_files:download_files:input.spec",
            "foo:_link",
        ] {
            assert!(output(2, name).is_err(), "{name}");
        }
    }
}
