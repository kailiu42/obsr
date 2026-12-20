use std::cmp::Ordering;
use std::collections::BTreeMap;

use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryPackage};
use obsr_model::types::{FileName, NameError, Producer};
use obsr_solv::{PackageOrder, orderpackids};
use rpm_version::Evr;

use crate::headers::{is_arch_package, provider_suffix};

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
        let suffix = provider_suffix(file.filename.as_str())?;
        // The native Arch reader has no header source. For job results the catalog
        // supplies the producer independently, including any multibuild flavor.
        if header.name.is_empty()
            || (suffix == "rpm" && matches!(header.arch.as_str(), "src" | "nosrc"))
            || (matches!(file.origin, BinaryOrigin::Job { .. })
                && !is_arch_package(suffix)
                && header.deps.source.as_deref().is_none_or(str::is_empty))
        {
            return None;
        }
        Some((header, suffix))
    }
}

pub(super) fn full_name(name: &str, suffix: &str) -> Result<FileName, NameError> {
    format!("{name}.{suffix}").try_into()
}

/// Keep Alpine winners separate from the legacy formats during format changes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SelectionKind {
    Legacy,
    Apk,
}

pub(super) fn select(
    mode: PackageOrder,
    candidates: Vec<Candidate<'_>>,
) -> BTreeMap<(&str, SelectionKind), Candidate<'_>> {
    let mut packages = BTreeMap::<_, Vec<_>>::new();
    for candidate in candidates {
        packages
            .entry(candidate.producer.as_str())
            .or_default()
            .push(candidate);
    }
    let order = orderpackids(mode, packages.keys().copied());
    let mut winners = BTreeMap::new();
    for package in order {
        if let Some(candidates) = packages.remove(package) {
            for candidate in candidates {
                use std::collections::btree_map::Entry;
                let kind = if candidate.suffix == "apk" {
                    SelectionKind::Apk
                } else {
                    SelectionKind::Legacy
                };
                match winners.entry((candidate.header.name.as_str(), kind)) {
                    Entry::Vacant(entry) => {
                        entry.insert(candidate);
                    }
                    Entry::Occupied(mut entry) if candidate.producer == entry.get().producer => {
                        if prefers(candidate, *entry.get()) {
                            entry.insert(candidate);
                        }
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }
    }
    winners
}

fn prefers(candidate: Candidate<'_>, previous: Candidate<'_>) -> bool {
    let left = candidate.header;
    let right = previous.header;
    // OBS's volatile_cmp compares each field separately with the RPM comparator,
    // even when a Debian upstream version contains a hyphen.
    let cmp = |left: &str, right: &str| obs_evr(left).cmp(&obs_evr(right));
    let arch = |arch: &str| matches!(arch, "noarch" | "all" | "any");
    left.epoch
        .cmp(&right.epoch)
        .then_with(|| cmp(&left.version, &right.version))
        .then_with(|| cmp(&left.release, &right.release))
        .then_with(|| arch(left.arch.as_str()).cmp(&arch(right.arch.as_str())))
        .then_with(|| left.arch.as_str().cmp(right.arch.as_str()))
        // Equal packages retain the first filename in OBS's bytewise order.
        .then_with(|| previous.file.filename.cmp(&candidate.file.filename))
        == Ordering::Greater
}

fn obs_evr(value: &str) -> Evr<'_> {
    let (epoch, rest) = value
        .split_once(':')
        .filter(|(epoch, _)| !epoch.is_empty() && epoch.bytes().all(|byte| byte.is_ascii_digit()))
        .unwrap_or(("0", value));
    let (version, release) = rest.rsplit_once('-').unwrap_or((rest, ""));
    Evr::new(epoch, version, release)
}

#[cfg(test)]
mod tests {
    use obsr_db::build::binaries::BinaryDeps;
    use obsr_model::types::{Attempt, JobId};
    use proptest::{collection, prop_assert_eq, proptest};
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
            let standard = select(PackageOrder::Standard, candidates.into());
            assert_eq!(standard[&("tool", SelectionKind::Legacy)].id, 1);
            assert_eq!(standard[&("tool", SelectionKind::Legacy)].suffix, "rpm");
            let maintenance = select(PackageOrder::MaintenanceRelease, candidates.into());
            assert_eq!(maintenance[&("tool", SelectionKind::Legacy)].id, 2);
            assert_eq!(maintenance[&("tool", SelectionKind::Legacy)].suffix, "deb");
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
            let mixed = select(mode, vec![uploaded, built]);
            assert_eq!(mixed[&("tool", SelectionKind::Legacy)].id, 1);
            let uploads = select(mode, vec![uploaded]);
            assert_eq!(uploads[&("tool", SelectionKind::Legacy)].id, 2);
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
            let winners = select(PackageOrder::Standard, candidates);
            assert_eq!(winners[&("tool", SelectionKind::Legacy)].id, 7);
        }
    }

    #[test]
    fn volatile_comparison_treats_debian_version_and_release_as_separate_fields() {
        let producer = Producer::Volatile;
        let mut left = binary("a.deb", 1, "1.0-9", "8", "amd64");
        let mut right = binary("b.deb", 1, "1.0.2", "1", "amd64");
        left.origin = BinaryOrigin::Upload;
        right.origin = BinaryOrigin::Upload;
        let candidates = [(&left, 1), (&right, 2)]
            .map(|(file, id)| Candidate::new(file, &producer, id).expect("eligible DEB"));
        assert_eq!(
            select(PackageOrder::Standard, candidates.into())[&("tool", SelectionKind::Legacy)].id,
            2
        );
    }

    proptest! {
        #[test]
        fn equivalent_version_spellings_leave_filenames_as_the_tie_breaker(
            padding in collection::vec(0usize..6, 2..12),
        ) {
            let producer = "pkg:feature".parse().expect("valid producer");
            let files: Vec<_> = padding.iter().enumerate().map(|(index, zeros)| {
                binary(
                    &format!("tool-{index:02}.deb"),
                    1,
                    &format!("{}1.{}2", "0".repeat(*zeros), "0".repeat(*zeros)),
                    "3",
                    "all",
                )
            }).collect();
            let candidates: Vec<_> = files.iter().enumerate().rev().map(|(index, file)| {
                let id = i64::try_from(index).expect("bounded test candidate index") + 1;
                Candidate::new(file, &producer, id).expect("eligible DEB")
            }).collect();
            prop_assert_eq!(select(PackageOrder::Standard, candidates)[&("tool", SelectionKind::Legacy)].id, 1);
        }
    }

    #[test]
    fn alpine_winner_is_independent_and_uses_the_rpm_volatile_comparator() {
        let producer = "a-tool".parse().expect("valid producer");
        let rpm = binary("tool-999.rpm", 0, "999", "1", "x86_64");
        let prerelease = binary("tool-1.0_rc1-r0.apk", 0, "1.0_rc1", "r0", "x86_64");
        let stable = binary("tool-1.0-r0.apk", 0, "1.0", "r0", "noarch");
        let winners = select(
            PackageOrder::Standard,
            [
                Candidate::new(&rpm, &producer, 1).expect("eligible RPM"),
                Candidate::new(&prerelease, &Producer::Volatile, 2).expect("eligible APK"),
                Candidate::new(&stable, &Producer::Volatile, 3).expect("eligible APK"),
            ]
            .into(),
        );
        assert_eq!(winners[&("tool", SelectionKind::Legacy)].id, 1);
        // APK version semantics rank _rc1 before the final release; volatile_cmp
        // still deliberately uses RPM's ordering for candidates of one producer.
        assert_eq!(winners[&("tool", SelectionKind::Apk)].id, 2);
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
            "tool.pkg.tar.zst.sig",
            "tool.ddeb",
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

        let renamed_source_rpm = binary("tool.rpm", 0, "1", "1", "src");
        assert!(Candidate::new(&renamed_source_rpm, &producer, 4).is_none());
    }
}
