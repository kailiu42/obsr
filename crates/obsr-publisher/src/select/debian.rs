use std::collections::{BTreeMap, HashMap};
use std::io::{Read as _, Seek as _};

use anyhow::{Context, Result, ensure};
use obsr_db::build::binaries::BinaryOrigin;
use obsr_filestore::{PublishArea, PublishedFormat, SealedSnapshot};
use obsr_model::types::{Arch, MultibuildName};
use obsr_storage_client::sign::openpgp::verify_armored_detached;
use regex::RegexSet;

use crate::debian::sources;

use super::{Artifact, Group, build_reader};

#[derive(Default)]
pub(super) struct BuildSources {
    by_arch: BTreeMap<Arch, BTreeMap<MultibuildName, Vec<(BinaryOrigin, Artifact)>>>,
}

impl BuildSources {
    pub(super) fn insert(
        &mut self,
        arch: &Arch,
        package: MultibuildName,
        mut companions: Vec<(BinaryOrigin, Artifact)>,
    ) {
        if !companions.is_empty() {
            companions.sort_unstable_by(|(_, a), (_, b)| a.filename.cmp(&b.filename));
            self.by_arch
                .entry(arch.clone())
                .or_default()
                .insert(package, companions);
        }
    }

    pub(super) fn resolve(
        &self,
        area: &PublishArea,
        id: i64,
        groups: &mut Vec<Group>,
        filters: &HashMap<Arch, RegexSet>,
        buffer: &mut [u8],
    ) -> Result<()> {
        let format = PublishedFormat::Debian;
        for groups in groups.chunk_by_mut(|a, b| a.arch == b.arch && a.package == b.package) {
            let mut declarations = groups
                .iter_mut()
                .filter(|group| group.from_build && group.debian_source(format))
                .peekable();
            let Some(first) = declarations.peek() else {
                continue;
            };
            let reader = build_reader(area, id, first)?;
            let filter = filters.get(&first.arch);
            let candidates = self
                .by_arch
                .get(&first.arch)
                .and_then(|packages| packages.get(&first.package))
                .map(Vec::as_slice)
                .unwrap_or_default();
            for group in declarations {
                let path = group.primary.path(format, &group.arch)?;
                ensure!(
                    group.primary.size <= sources::MAX_DSC_BYTES,
                    "Debian declaration {path} exceeds 1 MiB"
                );
                let mut file = reader.open_artifact(&path)?;
                group.primary.verify(&mut file, buffer)?;
                file.rewind()?;
                let source = sources::read(file)
                    .with_context(|| format!("reading Debian declaration {path}"))?;
                if filter.is_some_and(|filter| {
                    source.references.keys().any(|name| filter.is_match(name))
                }) {
                    continue;
                }
                let (id, attempt) = group.job.context("missing Debian source job")?;
                let expected = BinaryOrigin::Job { id, attempt };
                group.references = source
                    .references
                    .into_iter()
                    .map(|(name, declaration)| {
                        let (_, artifact) = candidates
                            .binary_search_by(|(_, file)| file.filename.as_str().cmp(&name))
                            .ok()
                            .map(|index| &candidates[index])
                            .filter(|(origin, _)| *origin == expected)
                            .with_context(|| {
                                format!("{path} references missing build artifact {name}")
                            })?;
                        ensure!(
                            artifact.size == declaration.size
                                && artifact.sha256.as_str() == declaration.sha256,
                            "{path} disagrees with build metadata for {name}"
                        );
                        Ok(artifact.clone())
                    })
                    .collect::<Result<_>>()?;
            }
        }
        // A validated declaration always has members. Only filtered new
        // declarations passed parsing without a resolved reference set.
        groups.retain(|group| {
            !group.from_build || !group.debian_source(format) || !group.references.is_empty()
        });
        Ok(())
    }
}

pub(super) fn verify_release(
    snapshot: &SealedSnapshot,
    key: &str,
    fingerprint: &str,
) -> Result<()> {
    const MAX_SIGNATURE: u64 = 16 * 1024;
    let mut signature = String::new();
    snapshot
        .open_root_file("Release.gpg")?
        .take(MAX_SIGNATURE + 1)
        .read_to_string(&mut signature)?;
    ensure!(
        signature.len() as u64 <= MAX_SIGNATURE,
        "invalid Release.gpg size"
    );
    verify_armored_detached(
        &mut snapshot.open_root_file("Release")?,
        &signature,
        key,
        fingerprint,
    )
    .context("invalid signature on the served Debian Release")
}
