//! Keep only the identity of each authorized selector, never its payload or header.

use std::collections::{HashMap, HashSet, hash_map::Entry};

use obsr_db::build::binaries::{Binary, BinaryKind};
use obsr_model::types::{FileName, MultibuildName, Producer, Prpa, Sha256};

use super::{ArtifactAccess, built_paths, package_filter, reads, shadowed};
use crate::{app::AppState, auth::Principal, error::ApiError};

#[derive(PartialEq, Eq)]
struct Fingerprint {
    id: i64,
    producer: Producer,
    filename: FileName,
    full_name: Option<FileName>,
    size: u64,
    sha256: Sha256,
}

impl Fingerprint {
    fn new(binary: Binary, full_name: Option<FileName>) -> Self {
        Self {
            id: binary.id,
            producer: binary.package,
            filename: binary.file.filename,
            full_name,
            size: binary.file.size,
            sha256: binary.file.sha256,
        }
    }
}

enum Member {
    Unique(Fingerprint),
    Ambiguous,
    Denied,
}

#[derive(Default)]
pub(super) struct Snapshot(HashMap<String, Member>);

impl Snapshot {
    fn record(&mut self, name: String, fingerprint: Fingerprint) {
        match self.0.entry(name) {
            Entry::Vacant(slot) => {
                slot.insert(Member::Unique(fingerprint));
            }
            Entry::Occupied(mut slot) if !matches!(slot.get(), Member::Denied) => {
                slot.insert(Member::Ambiguous);
            }
            _ => {}
        }
    }

    pub(super) fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub(super) fn denied(&self, name: &str) -> bool {
        matches!(self.0.get(name), Some(Member::Denied))
    }

    pub(super) fn unchanged(&self, current: &Self, name: &str) -> bool {
        matches!((self.0.get(name), current.0.get(name)),
            (Some(Member::Unique(old)), Some(Member::Unique(new))) if old == new)
    }
}

pub(super) async fn package(
    access: &ArtifactAccess<'_>,
    package: &MultibuildName,
    names: &[FileName],
) -> Result<(Snapshot, Vec<FileName>), ApiError> {
    let files = reads(access.state)?
        .list_binaries(access.target, package)
        .await?;
    let visible = package_filter(access.source, &files);
    let requested: HashSet<_> = names.iter().collect();
    let mut snapshot = Snapshot::default();
    let mut all = Vec::new();
    for row in files {
        let name = &row.file.filename;
        if !names.is_empty() && !requested.contains(name) || !visible(name.as_str()) {
            continue;
        }
        if !matches!(&row.package, Producer::Package(producer) if producer == package) {
            continue;
        }
        if names.is_empty() {
            all.push(name.clone());
        }
        snapshot.record(name.to_string(), Fingerprint::new(row, None));
    }
    Ok((snapshot, all))
}

pub(super) enum Pass {
    Initial,
    Refresh,
}

pub(super) async fn repository(
    access: &ArtifactAccess<'_>,
    names: &[String],
    pass: Pass,
) -> Result<(Snapshot, Vec<String>), ApiError> {
    let entries = reads(access.state)?.list_repository(access.target).await?;
    let built = built_paths(&entries);
    let mut sources = HashMap::new();
    let requested: HashSet<_> = names.iter().collect();
    let mut snapshot = Snapshot::default();
    let mut all = Vec::new();
    for entry in &entries {
        let BinaryKind::Package(header) = &entry.binary.file.kind else {
            continue;
        };
        let name = &header.name;
        if !names.is_empty() && !requested.contains(name) {
            continue;
        }
        let visible = if shadowed(entry, &built) {
            false
        } else {
            match access.visible(entry, &mut sources).await {
                Err(error) if matches!(pass, Pass::Refresh) && error.status().is_client_error() => {
                    false
                }
                result => result?,
            }
        };
        if !visible {
            snapshot.0.insert(name.clone(), Member::Denied);
            continue;
        }
        if names.is_empty() {
            all.push(name.clone());
        }
        let binary = &entry.binary;
        snapshot.record(
            name.clone(),
            Fingerprint {
                id: binary.id,
                producer: binary.package.clone(),
                filename: binary.file.filename.clone(),
                full_name: Some(entry.name.clone()),
                size: binary.file.size,
                sha256: binary.file.sha256.clone(),
            },
        );
    }
    Ok((snapshot, all))
}

pub(super) async fn refresh(
    state: &AppState,
    principal: &Principal,
    target: &Prpa,
    selection: &super::batches::Selection,
    range: std::ops::Range<usize>,
) -> Result<Snapshot, ApiError> {
    use super::batches::Selection;
    let subject = state.authz.subject_uncached(principal).await?;
    let producer = match selection {
        Selection::Package { package, .. } => Some(package),
        Selection::Repository { .. } => None,
    };
    let (access, id, ()) = ArtifactAccess::authorize(state, &subject, target, producer, |scope| {
        scope.download_binaries(Some(target.repository()), Some(target.arch()))?;
        Ok(())
    })
    .await?;
    super::super::repository::check_target(state, id, target).await?;
    let snapshot = match selection {
        Selection::Package {
            package: producer,
            binaries,
        } => package(&access, producer, &binaries[range]).await?.0,
        Selection::Repository { binaries, .. } => {
            repository(&access, &binaries[range], Pass::Refresh)
                .await?
                .0
        }
    };
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member() -> Fingerprint {
        Fingerprint {
            id: 1,
            producer: Producer::Package("src:flavor".parse().expect("flavor")),
            filename: "a-1.rpm".parse().expect("filename"),
            full_name: Some("a.rpm".parse().expect("full name")),
            size: 1,
            sha256: "a".repeat(64).parse().expect("digest"),
        }
    }

    #[test]
    fn only_unique_original_and_current_matches_qualify() {
        let mut original = Snapshot::default();
        let mut current = Snapshot::default();
        current.record("a".into(), member());
        assert!(!original.unchanged(&current, "a"));
        original.record("a".into(), member());
        assert!(original.unchanged(&current, "a"));
        current.record("a".into(), member());
        assert!(!original.unchanged(&current, "a"));
        assert!(!current.unchanged(&original, "a"));
        assert!(!original.unchanged(&current, "missing"));
    }

    #[test]
    fn same_digest_does_not_prove_identity() {
        let mut original = Snapshot::default();
        original.record("a".into(), member());
        for replacement in [
            Fingerprint { id: 2, ..member() },
            Fingerprint {
                producer: Producer::Package("src:other".parse().expect("other flavor")),
                ..member()
            },
            Fingerprint {
                full_name: Some("other.rpm".parse().expect("other full name")),
                ..member()
            },
            Fingerprint {
                filename: "other.rpm".parse().expect("other filename"),
                ..member()
            },
            Fingerprint {
                size: 2,
                ..member()
            },
            Fingerprint {
                sha256: "b".repeat(64).parse().expect("other digest"),
                ..member()
            },
        ] {
            let mut current = Snapshot::default();
            current.record("a".into(), replacement);
            assert!(!original.unchanged(&current, "a"));
        }
    }
}
