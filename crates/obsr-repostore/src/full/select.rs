use std::cmp::Ordering;
use std::collections::BTreeMap;

use anyhow::Result;
use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage};
use obsr_model::types::{FileName, NameError, Producer};
use obsr_solv::{PackageOrder, Pool, orderpackids};

use crate::headers::binary_suffix;

#[derive(Clone, Copy)]
pub(super) struct Candidate<'a> {
    pub(super) id: i64,
    pub(super) producer: &'a Producer,
    pub(super) file: &'a BinaryFile,
    pub(super) header: &'a BinaryPackage,
    pub(super) suffix: &'static str,
}

impl<'a> Candidate<'a> {
    pub(super) fn new(file: &'a BinaryFile, producer: &'a Producer, id: i64) -> Option<Self> {
        let (header, suffix) = Self::header(file)?;
        Some(Self {
            id,
            producer,
            file,
            header,
            suffix,
        })
    }

    pub(super) fn header(file: &BinaryFile) -> Option<(&BinaryPackage, &'static str)> {
        let BinaryKind::Package(header) = &file.kind else {
            return None;
        };
        if header.name.is_empty()
            || (matches!(file.origin, BinaryOrigin::Job { .. })
                && header.deps.source.as_deref().is_none_or(str::is_empty))
        {
            return None;
        }
        let filename = file.filename.as_str();
        if [".src.rpm", ".nosrc.rpm", ".patch.rpm"]
            .into_iter()
            .any(|suffix| filename.ends_with(suffix))
        {
            return None;
        }
        let (_, suffix) = binary_suffix(filename)?;
        Some((header, suffix))
    }
}

pub(super) fn full_name(name: &str, suffix: &str) -> Result<FileName, NameError> {
    format!("{name}.{suffix}").try_into()
}

pub(super) fn select(
    mode: PackageOrder,
    candidates: Vec<Candidate<'_>>,
) -> Result<BTreeMap<&str, Candidate<'_>>> {
    let mut packages = BTreeMap::<_, Vec<_>>::new();
    for candidate in candidates {
        packages
            .entry(candidate.producer.as_str())
            .or_default()
            .push(candidate);
    }
    let order = orderpackids(mode, packages.keys().copied());
    let mut comparator = None;
    let mut winners = BTreeMap::<&str, Candidate<'_>>::new();
    for package in order {
        if let Some(candidates) = packages.remove(package) {
            for candidate in candidates {
                use std::collections::btree_map::Entry;
                match winners.entry(&candidate.header.name) {
                    Entry::Vacant(entry) => {
                        entry.insert(candidate);
                    }
                    Entry::Occupied(mut entry) if candidate.producer == entry.get().producer => {
                        if prefers(candidate, *entry.get(), &mut comparator)? {
                            entry.insert(candidate);
                        }
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }
    }
    Ok(winners)
}

fn prefers(
    candidate: Candidate<'_>,
    previous: Candidate<'_>,
    comparator: &mut Option<Pool>,
) -> Result<bool> {
    let left = candidate.header;
    let right = previous.header;
    let order = left.epoch.cmp(&right.epoch);
    let order = if order == Ordering::Equal
        && (left.version != right.version || left.release != right.release)
    {
        // OBS uses RPM's volatile comparison even when the output formats differ.
        let pool = comparator.get_or_insert_with(Pool::new);
        pool.evrcmp(
            &format!("{}-{}", left.version, left.release),
            &format!("{}-{}", right.version, right.release),
        )?
    } else {
        order
    };
    let arch = |arch: &str| matches!(arch, "noarch" | "all" | "any");
    let order = order
        .then_with(|| arch(left.arch.as_str()).cmp(&arch(right.arch.as_str())))
        .then_with(|| left.arch.as_str().cmp(right.arch.as_str()))
        // Equal packages retain the first filename in OBS's bytewise order.
        .then_with(|| previous.file.filename.cmp(&candidate.file.filename));
    Ok(order == Ordering::Greater)
}

#[cfg(test)]
mod tests {
    use obsr_db::build::binaries::BinaryDeps;
    use obsr_model::types::{Attempt, JobId};
    use time::OffsetDateTime;

    use super::*;

    fn binary(filename: &str, epoch: u32, version: &str, release: &str, arch: &str) -> BinaryFile {
        BinaryFile {
            filename: filename.parse().expect("valid artifact filename"),
            kind: BinaryKind::Package(Box::new(BinaryPackage {
                name: "tool".into(),
                epoch,
                version: version.into(),
                release: release.into(),
                arch: arch.parse().expect("valid architecture"),
                hdrmd5: "1234567890abcdef1234567890abcdef"
                    .parse()
                    .expect("valid header checksum"),
                deps: BinaryDeps {
                    source: Some("tool".into()),
                    ..BinaryDeps::default()
                },
            })),
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .parse()
                .expect("valid binary checksum"),
            size: 42,
            mtime: OffsetDateTime::UNIX_EPOCH,
            origin: BinaryOrigin::Job {
                id: JobId::new(1),
                attempt: Attempt::new(1),
            },
        }
    }

    #[test]
    fn producer_order_outweighs_versions_and_maintenance_changes_the_winner() {
        let a = "a.9".parse().expect("valid incident package");
        let b = "b.10".parse().expect("valid incident package");
        let rpm = binary("tool.rpm", 0, "1", "1", "x86_64");
        let deb = binary("tool.deb", 9, "99", "1", "all");
        let a = Candidate::new(&rpm, &a, 1).expect("eligible RPM");
        let b = Candidate::new(&deb, &b, 2).expect("eligible DEB");
        for candidates in [[a, b], [b, a]] {
            let standard = select(PackageOrder::Standard, candidates.into())
                .expect("standard repository selection");
            assert_eq!(standard["tool"].id, 1);
            assert_eq!(standard["tool"].suffix, "rpm");
            let maintenance = select(PackageOrder::MaintenanceRelease, candidates.into())
                .expect("maintenance repository selection");
            assert_eq!(maintenance["tool"].id, 2);
            assert_eq!(maintenance["tool"].suffix, "deb");
        }
    }

    #[test]
    fn uploads_are_selected_only_when_no_build_producer_supplies_the_binary() {
        let producer = "z-tool.1".parse().expect("valid incident package");
        let built = binary("tool-1.rpm", 0, "1", "1", "x86_64");
        let mut uploaded = binary("tool-99.rpm", 9, "99", "1", "noarch");
        uploaded.origin = BinaryOrigin::Upload;
        let built = Candidate::new(&built, &producer, 1).expect("eligible build result");
        let uploaded = Candidate::new(&uploaded, &Producer::Volatile, 2).expect("eligible upload");
        for mode in [PackageOrder::Standard, PackageOrder::MaintenanceRelease] {
            let mixed = select(mode, vec![uploaded, built]).expect("mixed selection");
            assert_eq!(mixed["tool"].id, 1);
            let uploads = select(mode, vec![uploaded]).expect("upload-only selection");
            assert_eq!(uploads["tool"].id, 2);
        }
    }

    #[test]
    fn within_a_producer_evr_beats_arch_and_ties_keep_first_filename() {
        let producer = "tool:flavor".parse().expect("valid flavored package");
        let older_epoch = binary("a.rpm", 0, "99", "1", "noarch");
        let older_version = binary("b.rpm", 1, "1.9", "20", "noarch");
        let pre_release = binary("c.rpm", 1, "1.10~rc", "20", "noarch");
        let older_release = binary("d.rpm", 1, "1.10", "2", "noarch");
        let arch_specific = binary("e.rpm", 1, "1.10", "10", "x86_64");
        let later_filename = binary("g.rpm", 1, "1.10", "10", "noarch");
        let winner = binary("f.rpm", 1, "1.10", "10", "noarch");
        let files = [
            older_epoch,
            older_version,
            pre_release,
            older_release,
            arch_specific,
            later_filename,
            winner,
        ];
        let candidates: Vec<_> = files
            .iter()
            .zip(1..)
            .map(|(file, id)| Candidate::new(file, &producer, id).expect("eligible RPM"))
            .collect();
        let mut reversed = candidates.clone();
        reversed.reverse();
        for candidates in [candidates, reversed] {
            let winners = select(PackageOrder::Standard, candidates).expect("RPM selection");
            assert_eq!(winners["tool"].id, 7);
        }
    }

    #[test]
    fn distinguishes_compound_suffixes_and_excludes_source_and_patch_packages() {
        let producer = "tool".parse().expect("valid package");
        let arch = binary("tool-1-any.pkg.tar.zst", 0, "1", "1", "any");
        let candidate = Candidate::new(&arch, &producer, 1).expect("eligible Arch package");
        assert_eq!(
            full_name("tool", candidate.suffix)
                .expect("valid full name")
                .as_str(),
            "tool.pkg.tar.zst"
        );
        for name in [
            "tool.src.rpm",
            "tool.nosrc.rpm",
            "tool.patch.rpm",
            "tool.pkg.tar",
        ] {
            let file = binary(name, 0, "1", "1", "any");
            assert!(Candidate::new(&file, &producer, 2).is_none(), "{name}");
        }
        let mut missing_source = binary("tool.rpm", 0, "1", "1", "any");
        let BinaryKind::Package(header) = &mut missing_source.kind else {
            panic!("fixture lacks binary metadata");
        };
        header.deps.source = None;
        assert!(Candidate::new(&missing_source, &producer, 3).is_none());
        missing_source.origin = BinaryOrigin::Upload;
        assert!(Candidate::new(&missing_source, &Producer::Volatile, 3).is_some());
    }
}
