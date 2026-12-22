use obsr_db::build::workers::is_component_version;
use obsr_db::redis::{Redis, RedisOp, WorkerBuildCrate, WorkerBuildMetadata, best_effort};
use obsr_proto::worker::v1::CrateVersion;
use tokio::sync::watch;

include!(concat!(env!("OUT_DIR"), "/component.rs"));

const MAX_CRATE_NAME_BYTES: usize = 64;
const COMMIT_HEX_BYTES: usize = 12;

pub(super) fn metadata(
    worker_version: &str,
    git_commit: String,
    mut crates: Vec<CrateVersion>,
) -> Option<WorkerBuildMetadata> {
    if git_commit.len() != COMMIT_HEX_BYTES
        || !git_commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        || !is_component_version(worker_version)
        || crates.len() > WORKSPACE_CRATES.len()
        || crates.iter().any(|entry| {
            entry.name.len() > MAX_CRATE_NAME_BYTES
                || !WORKSPACE_CRATES.contains(&entry.name.as_str())
                || !is_component_version(&entry.version)
        })
    {
        return None;
    }
    crates.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    if crates.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return None;
    }
    Some(WorkerBuildMetadata {
        git_commit,
        crates: crates
            .into_iter()
            .map(|CrateVersion { name, version }| WorkerBuildCrate { name, version })
            .collect(),
    })
}

pub(super) fn publish(
    redis: Redis,
    worker: String,
    registration: i64,
    session: String,
    metadata: Option<WorkerBuildMetadata>,
) -> watch::Sender<()> {
    // One background task and one pending sighting per session. Slow or
    // unavailable Valkey cannot queue writes or slow assignment processing.
    let (send, mut receive) = watch::channel(());
    tokio::spawn(async move {
        let register = async || {
            best_effort(
                RedisOp::RegisterWorkerBuild,
                redis
                    .register_worker_build(&worker, registration, &session, metadata.as_ref())
                    .await,
            )
        };
        let refresh = async || {
            best_effort(
                RedisOp::RefreshWorkerBuild,
                redis.refresh_worker_build(&worker, &session).await,
            )
        };
        if register().await == Some(false) {
            return;
        }
        while receive.changed().await.is_ok() {
            if refresh().await != Some(false) {
                continue;
            }
            // The key may have expired or the registration write may have
            // failed. The registration generation fences old writes.
            match register().await {
                Some(false) => return,
                Some(true) => {
                    let _ = refresh().await;
                }
                None => {}
            }
        }
    });
    send
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "012345abcdef";

    fn entry(name: &str, version: &str) -> CrateVersion {
        CrateVersion {
            name: name.into(),
            version: version.into(),
        }
    }

    #[test]
    fn accepts_release_metadata_and_sorts_crates() {
        let data = metadata(
            "2.0.0-rc.1+release.2",
            COMMIT.into(),
            vec![entry("obsr-proto", "1.0.0"), entry("obsr-model", "0.4.0")],
        )
        .expect("recognizes bounded workspace build information");
        assert_eq!(data.git_commit, COMMIT);
        assert_eq!(
            data.crates
                .iter()
                .map(|entry| (entry.name.as_str(), entry.version.as_str()))
                .collect::<Vec<_>>(),
            [("obsr-model", "0.4.0"), ("obsr-proto", "1.0.0")]
        );
    }

    #[test]
    fn rejects_absent_or_invalid_build_metadata() {
        for (version, commit, crates) in [
            ("1.0.0", "", vec![]),
            ("1.0.0", "01234567", vec![entry("obsr-model", "1.0.0")]),
            ("1.0.0", "z12345abcdef", vec![]),
            ("1.0.0", "012345ABCDEF", vec![]),
            ("invalid", COMMIT, vec![]),
            ("1.0.0", COMMIT, vec![entry("obsr-nonmember", "1.0.0")]),
            ("1.0.0", COMMIT, vec![entry("obsr-model", "1.0")]),
            (
                "1.0.0",
                COMMIT,
                vec![entry("obsr-model", &format!("1.0.0+{}", "x".repeat(129)))],
            ),
            (
                "1.0.0",
                COMMIT,
                vec![entry("obsr-model", "1.0.0"), entry("obsr-model", "2.0.0")],
            ),
            (
                "1.0.0",
                COMMIT,
                vec![entry("obsr-model", "1.0.0"); WORKSPACE_CRATES.len() + 1],
            ),
        ] {
            assert!(
                metadata(version, commit.into(), crates).is_none(),
                "invalid metadata for version {version:?}, commit {commit:?}"
            );
        }
    }
}
