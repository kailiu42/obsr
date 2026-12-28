use std::io::Write as _;

use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin};
use obsr_model::types::{Attempt, JobId};
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::*;

const RPM: &str = "hello-1-1.noarch.rpm";
const ARCH: &str = "hello-1-1-x86_64.pkg.tar.zst";
const ARCH_SIG: &str = "hello-1-1-x86_64.pkg.tar.zst.sig";
const DSC: &str = "hello_1.dsc";
const UPSTREAM: &str = "hello_1.orig.tar.xz";
const UPSTREAM_SIG: &str = "hello_1.orig.tar.xz.asc";

fn file(format: PublishedFormat, arch: &Arch, filename: &str, sha256: Sha256) -> Result<Artifact> {
    Artifact::from_result(
        format,
        arch,
        1,
        BinaryFile {
            filename: filename.parse()?,
            kind: BinaryKind::Other,
            sha256,
            size: 3,
            mtime: OffsetDateTime::UNIX_EPOCH,
            origin: BinaryOrigin::Job {
                id: JobId::new(1),
                attempt: Attempt::new(1),
            },
        },
    )
}

fn group(
    format: PublishedFormat,
    arch: &str,
    package: &str,
    filename: &str,
    digest: &str,
) -> Result<Group> {
    let arch = arch.parse()?;
    Ok(Group {
        primary: file(format, &arch, filename, digest.repeat(64).parse()?)?,
        signature: None,
        references: Vec::new(),
        provenance: Some(Provenance {
            package_id: 1,
            path_repository_id: None,
        }),
        arch,
        package: package.parse()?,
        job: Some((JobId::new(1), Attempt::new(1))),
        transfer: None,
        from_build: true,
    })
}

const SOURCE_RPM: &str = "obsr-repostore-fixture-1-1.src.rpm";

#[test]
fn source_rpm_selection_is_stable_and_keeps_shared_winning_origins() -> Result<()> {
    for (producers, expected) in [
        (vec![("hello", "a"), ("hello:contrib", "b")], vec!["hello"]),
        (vec![("hello:contrib", "b"), ("hello", "a")], vec!["hello"]),
        (
            vec![("hello:z", "b"), ("hello:a", "a"), ("hello:b", "a")],
            vec!["hello:a", "hello:b"],
        ),
        (
            vec![("hello", "a"), ("hello:contrib", "a")],
            vec!["hello", "hello:contrib"],
        ),
    ] {
        let mut manifest = Manifest::new(RepoFormat::RpmMd, None, "standard".parse()?);
        for (producer, digest) in producers {
            manifest.groups.push(group(
                PublishedFormat::RpmMd,
                "x86_64",
                producer,
                SOURCE_RPM,
                digest,
            )?);
        }
        manifest.reconcile_source_rpms(|_| Ok(0))?;
        assert_eq!(destinations(&manifest.groups)?.len(), 1);
        assert_eq!(
            manifest
                .groups
                .iter()
                .map(|group| group.package.as_str())
                .collect::<Vec<_>>(),
            expected
        );
    }
    Ok(())
}

#[test]
fn source_rpm_selection_cannot_mask_other_destination_conflicts() -> Result<()> {
    for (filename, arch, package, origin) in [
        (SOURCE_RPM, "x86_64", "other:flavor", Some(1)),
        (SOURCE_RPM, "x86_64", "hello:other", Some(2)),
        (SOURCE_RPM, "x86_64", "hello:other", None),
        (SOURCE_RPM, "x86_64", "hello:contrib", Some(1)),
        (SOURCE_RPM, "aarch64", "hello:other", Some(1)),
        ("hello-1-1.nosrc.rpm", "x86_64", "hello:other", Some(1)),
        (RPM, "x86_64", "hello:other", Some(1)),
    ] {
        let format = PublishedFormat::RpmMd;
        let mut manifest = Manifest::new(RepoFormat::RpmMd, None, "standard".parse()?);
        let mut outsider = group(format, arch, package, filename, "c")?;
        outsider.provenance = origin.map(|package_id| Provenance {
            package_id,
            path_repository_id: None,
        });
        // Do not rely solely on pairwise comparisons with the first flavor.
        manifest.groups = vec![
            group(format, "x86_64", "hello", filename, "a")?,
            group(
                format,
                "x86_64",
                "hello:contrib",
                filename,
                if arch == "aarch64" { "a" } else { "b" },
            )?,
            outsider,
        ];
        manifest.reconcile_source_rpms(|_| panic!("unrelated conflict must not open an RPM"))?;
        let error = destinations(&manifest.groups).expect_err("genuine path conflict");
        assert!(
            error
                .to_string()
                .contains("conflicting repository destination")
        );
    }
    Ok(())
}

#[test]
fn source_rpm_selection_checks_header_identity_epoch_and_content() -> Result<()> {
    use sha2::{Digest, Sha256 as Hasher};

    const MAIN: &[u8] = include_bytes!("../../tests/data/main.src.rpm");
    const CONTRIB: &[u8] = include_bytes!("../../tests/data/contrib.src.rpm");
    const OTHER_EPOCH: &[u8] = include_bytes!("../../tests/data/epoch.src.rpm");
    const BINARY: &[u8] = include_bytes!("../../../obsr-repostore/tests/data/fixture-1.rpm");
    for (other, filename, mismatch, expected) in [
        (
            OTHER_EPOCH,
            SOURCE_RPM,
            false,
            "different source RPM epochs",
        ),
        (BINARY, SOURCE_RPM, false, "invalid source RPM identity"),
        (&MAIN[..32], SOURCE_RPM, false, "invalid source RPM headers"),
        (
            CONTRIB,
            "wrong-1-1.src.rpm",
            false,
            "invalid source RPM identity",
        ),
        (CONTRIB, SOURCE_RPM, true, "content mismatch"),
    ] {
        let mut manifest = Manifest::new(RepoFormat::RpmMd, None, "standard".parse()?);
        for (package, bytes) in [("hello", MAIN), ("hello:contrib", other)] {
            let mut group = group(PublishedFormat::RpmMd, "x86_64", package, filename, "a")?;
            group.primary.size = bytes.len() as u64;
            group.primary.sha256 = if mismatch && package == "hello:contrib" {
                "b".repeat(64).parse()?
            } else {
                hex::encode(Hasher::digest(bytes)).parse()?
            };
            manifest.groups.push(group);
        }
        let error = manifest
            .reconcile_source_rpms(|group| {
                let bytes = if group.package.as_str() == "hello" {
                    MAIN
                } else {
                    other
                };
                let mut file = tempfile::tempfile()?;
                file.write_all(bytes)?;
                std::io::Seek::rewind(&mut file)?;
                group.primary.verify_source_rpm(file, &mut [0; 4096], None)
            })
            .expect_err("unverified source RPM candidates must fail publication");
        assert!(error.to_string().contains(expected), "{error:#}");
    }
    Ok(())
}

#[test]
fn missing_companion_cannot_mask_inconsistent_verified_group_owners() -> Result<()> {
    use obsr_db::build::jobs::JobAttempt;
    use obsr_db::build::provenance::ProvenanceMatch::{Missing, Verified};

    let format = PublishedFormat::Debian;
    let mut source = group(format, "x86_64", "hello", DSC, "a")?;
    source.provenance = None;
    source.references = vec![
        file(format, &source.arch, UPSTREAM, "b".repeat(64).parse()?)?,
        file(format, &source.arch, UPSTREAM_SIG, "c".repeat(64).parse()?)?,
    ];
    let job = JobAttempt {
        id: JobId::new(1),
        attempt: Attempt::new(1),
    };
    let error = super::manifest::apply_group_provenance(
        &mut [source],
        vec![
            Verified { package_id: 1, job },
            Missing,
            Verified { package_id: 2, job },
        ],
    )
    .expect_err("different owners in the same group conflict");
    assert!(error.to_string().contains("inconsistent build provenance"));
    Ok(())
}

#[test]
fn policy_applies_per_package_overrides_before_deduplication() -> Result<()> {
    let mut document: Value =
        serde_json::from_str(include_str!("../../tests/data/publication_policy_v1.json"))?;
    let rules = &mut document["architectures"]["x86_64"];
    rules["publish"] = json!(false);
    rules["publishfilter"] = json!([]);
    document.sort_all_objects();
    use sha2::Digest as _;
    let digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&document)?));
    let policy = PublicationPolicy::from_lastcheck(Some(&json!({
        "publication_policy": document, "policy_digest": digest
    })))?;
    let format = PublishedFormat::Debian;
    for (arch, package, filename, allowed) in [
        ("x86_64", "private:flavor", "hello_1_amd64.deb", true),
        ("x86_64", "private:flavor", "hello_1_amd64.ddeb", false),
        (
            "x86_64",
            "private:flavor",
            "hello-dbgsym_1_amd64.deb",
            false,
        ),
        ("x86_64", "private:flavor", DSC, false),
        ("x86_64", "other", "hello_1_amd64.deb", false),
        ("aarch64", "private", "hello_1_arm64.deb", false),
    ] {
        let candidate = group(format, arch, package, filename, "a")?;
        assert_eq!(
            eligible(&candidate, format, &policy, &HashSet::new()),
            allowed
        );
    }
    Ok(())
}

#[test]
fn publish_filter_excludes_the_group_if_either_basename_matches() -> Result<()> {
    let format = PublishedFormat::Arch;
    let mut pair = group(format, "x86_64", "hello", ARCH, "a")?;
    pair.signature = Some(file(format, &pair.arch, ARCH_SIG, "b".repeat(64).parse()?)?);
    assert!(filtered(&pair, &RegexSet::new([r"\.zst$"])?));
    assert!(filtered(&pair, &RegexSet::new(["other", r"\.sig$"])?));
    assert!(!filtered(&pair, &RegexSet::new(["^x86_64/", r"\.rpm$"])?));
    Ok(())
}

#[test]
fn identical_targets_preserve_all_origins_through_a_manifest_and_withdrawal() -> Result<()> {
    let format = PublishedFormat::RpmMd;
    let mut current = Manifest::new(RepoFormat::RpmMd, None, "standard".parse()?);
    current.inputs = [("x86_64".parse()?, 1), ("aarch64".parse()?, 2)].into();
    current.groups = vec![
        group(format, "x86_64", "hello", RPM, "a")?,
        group(format, "aarch64", "hello", RPM, "a")?,
    ];
    current.sort_groups();
    let mut carried = Manifest::read(&serde_json::to_vec(&current)?, &current.inputs, None)?;
    let withdrawn = &carried.groups[0];
    let withdrawn_arch = withdrawn.arch.clone();
    let withdrawn_package = withdrawn.package.clone();
    let excluded = HashSet::from([(&withdrawn_arch, Some(&withdrawn_package))]);
    carried
        .groups
        .retain(|group| eligible(group, format, &PublicationPolicy::default(), &excluded));
    let files = destinations(&carried.groups)?;
    assert!(files.contains_key("noarch/hello-1-1.noarch.rpm"));
    assert_eq!(carried.groups[0].arch.as_str(), "aarch64");
    Ok(())
}

#[test]
fn conflict_is_per_destination_not_per_basename() -> Result<()> {
    let format = PublishedFormat::RpmMd;
    let groups = [
        group(format, "x86_64", "hello", RPM, "a")?,
        group(format, "aarch64", "hello", RPM, "b")?,
    ];
    assert!(
        destinations(&groups).is_err(),
        "different bytes at the same path"
    );

    let format = PublishedFormat::Arch;
    let groups = [
        group(format, "x86_64", "hello", ARCH, "a")?,
        group(format, "aarch64", "hello", ARCH, "b")?,
    ];
    let files = destinations(&groups)?;
    assert!(files.contains_key(&format!("x86_64/{ARCH}")[..]));
    assert!(files.contains_key(&format!("aarch64/{ARCH}")[..]));
    Ok(())
}

#[test]
fn withdrawing_one_signed_origin_drops_the_signature_with_its_package() -> Result<()> {
    let format = PublishedFormat::Arch;
    let mut normal = group(format, "x86_64", "hello", ARCH, "a")?;
    normal.signature = Some(file(
        format,
        &normal.arch,
        ARCH_SIG,
        "b".repeat(64).parse()?,
    )?);
    let debug = "hello-debug-1-1-x86_64.pkg.tar.zst";
    let mut protected = group(format, "x86_64", "hello:debug", debug, "c")?;
    protected.signature = Some(file(
        format,
        &protected.arch,
        &format!("{debug}.sig"),
        "d".repeat(64).parse()?,
    )?);
    let arch = protected.arch.clone();
    let flavor = protected.package.clone();
    let excluded = HashSet::from([(&arch, Some(&flavor))]);
    let mut groups = vec![normal, protected];
    groups.retain(|group| eligible(group, format, &PublicationPolicy::default(), &excluded));
    let files = destinations(&groups)?;
    assert!(files.contains_key(&format!("x86_64/{ARCH}")[..]));
    assert!(files.contains_key(&format!("x86_64/{ARCH_SIG}")[..]));
    assert!(!files.contains_key(&format!("x86_64/{debug}")[..]));
    assert!(!files.contains_key(&format!("x86_64/{debug}.sig")[..]));
    Ok(())
}

#[test]
fn debian_source_manifest_keeps_complete_groups_across_filtering_and_withdrawals() -> Result<()> {
    let format = PublishedFormat::Debian;
    let digest: Sha256 = "e".repeat(64).parse()?;
    let mut manifest = Manifest::new(
        RepoFormat::Debian,
        Some(digest.clone()),
        "standard".parse()?,
    );
    manifest.inputs = [("x86_64".parse()?, 1), ("aarch64".parse()?, 2)].into();
    for arch in ["x86_64", "aarch64"] {
        let mut source = group(format, arch, "hello", DSC, "a")?;
        for name in [UPSTREAM, UPSTREAM_SIG] {
            source
                .references
                .push(file(format, &source.arch, name, "b".repeat(64).parse()?)?);
        }
        manifest.groups.push(source);
    }
    let mut carried = Manifest::read(
        &serde_json::to_vec(&manifest)?,
        &manifest.inputs,
        Some(&digest),
    )?;
    let withdrawn = &manifest.groups[0];
    let excluded = HashSet::from([(&withdrawn.arch, Some(&withdrawn.package))]);
    carried
        .groups
        .retain(|group| eligible(group, format, &PublicationPolicy::default(), &excluded));
    let files = destinations(&carried.groups)?;
    for name in [DSC, UPSTREAM, UPSTREAM_SIG] {
        assert!(files.contains_key(format!("src/{name}").as_str()));
    }
    let filter = RegexSet::new([r"\.asc$"])?;
    carried.groups.retain(|group| !filtered(group, &filter));
    assert!(destinations(&carried.groups)?.is_empty());

    // An old-style group without references is valid for RPM and binary
    // packages, but must not be accepted as a carried Debian source group.
    let mut broken = serde_json::to_value(&manifest)?;
    broken["groups"][0]
        .as_object_mut()
        .context("manifest source group")?
        .remove("references");
    assert!(
        Manifest::read(
            &serde_json::to_vec(&broken)?,
            &manifest.inputs,
            Some(&digest)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn fresh_debian_source_resolves_only_its_own_attempt_and_referenced_basenames() -> Result<()> {
    use std::fs;

    use obsr_db::build::{jobs::JobAttempt, provenance::ProvenanceMatch};
    use sha2::Digest as _;

    use super::debian::BuildSources;

    const REPO: i64 = 41;
    let format = PublishedFormat::Debian;
    let root = tempfile::tempdir()?;
    fs::write(
        root.path().join(".obsr-volume"),
        b"obsr-volume-v1\nrepo\ntest\n",
    )?;
    let dir = root.path().join("build/41/x86_64/hello");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(".success-job"), b"1/1")?;
    let reference_sha256: Sha256 = hex::encode(sha2::Sha256::digest(b"abc")).parse()?;
    let dsc = format!(
        "Source: hello\nVersion: 1\n\
         Files:\n 900150983cd24fb0d6963f7d28e17f72 3 {UPSTREAM}\n\
         Checksums-Sha256:\n {reference_sha256} 3 {UPSTREAM}\n"
    );
    fs::write(dir.join(DSC), &dsc)?;
    let area = PublishArea::open(root.path())?;
    let candidate = || -> Result<Group> {
        let mut source = group(format, "x86_64", "hello", DSC, "a")?;
        source.primary.sha256 = hex::encode(sha2::Sha256::digest(dsc.as_bytes())).parse()?;
        source.primary.size = dsc.len() as u64;
        Ok(source)
    };
    let mut groups = vec![candidate()?];
    let mut sources = BuildSources::default();
    let mut buffer = [0; 512];
    let no_filters = HashMap::new();
    let with_attempt = |attempt| BinaryOrigin::Job {
        id: JobId::new(1),
        attempt: Attempt::new(attempt),
    };
    let companions = |arch: &Arch, attempt, package_id| -> Result<Vec<_>> {
        [UPSTREAM, UPSTREAM_SIG]
            .into_iter()
            .map(|name| {
                Ok(BuildCompanion {
                    origin: with_attempt(attempt),
                    artifact: file(format, arch, name, reference_sha256.clone())?,
                    proof: Some(ProvenanceMatch::Verified {
                        package_id,
                        job: JobAttempt {
                            id: JobId::new(1),
                            attempt: Attempt::new(attempt),
                        },
                    }),
                })
            })
            .collect()
    };
    let arch = groups[0].arch.clone();
    let package = groups[0].package.clone();
    let other_arch = "aarch64".parse()?;
    sources.insert(&other_arch, package.clone(), companions(&other_arch, 1, 1)?);
    sources.insert(&arch, "other".parse()?, companions(&arch, 1, 1)?);
    sources.insert(&arch, package.clone(), companions(&arch, 2, 1)?);
    let missing = sources
        .resolve(&area, REPO, &mut groups, &no_filters, &mut buffer)
        .expect_err("a different arch, producer or attempt cannot supply source members");
    assert!(missing.to_string().contains(UPSTREAM));

    sources.insert(&arch, package.clone(), companions(&arch, 1, 2)?);
    let wrong_owner = sources
        .resolve(&area, REPO, &mut groups, &no_filters, &mut buffer)
        .expect_err("matching bytes and job cannot substitute a different source owner");
    assert!(wrong_owner.to_string().contains("build provenance"));

    sources.insert(&arch, package, companions(&arch, 1, 1)?);
    sources.resolve(&area, REPO, &mut groups, &no_filters, &mut buffer)?;
    let files = destinations(&groups)?;
    assert!(files.contains_key(format!("src/{UPSTREAM}").as_str()));
    assert!(!files.contains_key(format!("src/{UPSTREAM_SIG}").as_str()));

    let filters = HashMap::from([(arch, RegexSet::new([r"\.orig\.tar\.xz$"])?)]);
    let mut filtered = vec![candidate()?];
    sources.resolve(&area, REPO, &mut filtered, &filters, &mut buffer)?;
    assert!(destinations(&filtered)?.is_empty());
    Ok(())
}

#[test]
fn manifest_rejects_missing_signature_remapped_target_and_wrong_policy() -> Result<()> {
    let format = PublishedFormat::Arch;
    let digest: Sha256 = "e".repeat(64).parse()?;
    let mut manifest = Manifest::new(RepoFormat::Arch, Some(digest.clone()), "standard".parse()?);
    manifest.inputs.insert("x86_64".parse()?, 2);
    let mut package = group(format, "x86_64", "hello", ARCH, "a")?;
    package.signature = Some(file(
        format,
        &package.arch,
        ARCH_SIG,
        "b".repeat(64).parse()?,
    )?);
    manifest.groups.push(package);
    let value = serde_json::to_value(&manifest)?;
    let read = |value: &Value, policy| {
        Manifest::read(&serde_json::to_vec(value)?, &manifest.inputs, policy)
    };
    assert!(read(&value, Some(&digest)).is_ok());
    assert!(read(&value, None).is_err());
    let mut missing = value.clone();
    missing["groups"][0]["signature"] = Value::Null;
    assert!(read(&missing, Some(&digest)).is_err());
    let mut remapped = value;
    remapped["groups"][0]["primary"]["target"] = json!(format!("aarch64/{ARCH}"));
    assert!(read(&remapped, Some(&digest)).is_err());
    Ok(())
}

#[test]
fn legacy_manifest_derives_canonical_rpm_path_with_no_build_reopen() -> Result<()> {
    let inputs = [("x86_64".parse()?, 5)].into();
    let old = json!({
        "inputs": &inputs,
        "files": [{
            "arch": "x86_64",
            "package": "hello",
            "filename": RPM,
            "binary_id": 5,
            "sha256": "e".repeat(64),
            "size": 1024
        }]
    });
    let decoded = Manifest::read(&serde_json::to_vec(&old)?, &inputs, None)?;
    let group = &decoded.groups[0];
    assert_eq!(group.primary.target, "noarch/hello-1-1.noarch.rpm");
    assert!(
        !group.from_build,
        "legacy snapshots must survive build-view cleanup"
    );
    Ok(())
}

#[test]
fn same_size_rebuild_with_new_bytes_disables_metadata_reuse() -> Result<()> {
    let format = PublishedFormat::RpmMd;
    let old = [group(format, "x86_64", "hello", RPM, "a")?];
    let new = [group(format, "x86_64", "hello", RPM, "b")?];
    assert!(!reusable(&old, &new));
    Ok(())
}

#[test]
fn content_verification_rejects_same_length_corruption() -> Result<()> {
    use std::io::{Seek as _, SeekFrom};

    let path = file(
        PublishedFormat::RpmMd,
        &"x86_64".parse()?,
        RPM,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".parse()?,
    )?;
    for (bytes, valid) in [(b"abc", true), (b"bad", false)] {
        let mut entry = tempfile::tempfile()?;
        entry.write_all(bytes)?;
        entry.seek(SeekFrom::Start(0))?;
        assert_eq!(path.verify(entry, &mut [0; 2]).is_ok(), valid);
    }
    Ok(())
}

#[tokio::test]
async fn a_rotated_key_rejects_an_intact_package_and_sidecar() -> Result<()> {
    use obsr_storage_client::sign::{proto::SignatureType, testing::TestSigner};
    use sha2::Digest as _;
    use std::io::Seek as _;

    let signer = TestSigner::new().await?;
    let client = signer.client();
    let signed = client
        .prepare("Example", SignatureType::Binary, None)
        .await?
        .digest(b"abc")?
        .sign(&client)
        .await?;
    let packet = signed.to_binary()?;
    let arch = "x86_64".parse()?;
    let artifact = |name: &str, data: &[u8]| -> Result<_> {
        let digest = hex::encode(sha2::Sha256::digest(data)).parse()?;
        let mut item = file(PublishedFormat::Arch, &arch, name, digest)?;
        item.size = data.len() as u64;
        Ok(item)
    };
    let package = artifact(ARCH, b"abc")?;
    let signature = artifact(ARCH_SIG, &packet)?;
    let pinned = |data: &[u8]| -> Result<_> {
        let mut fd = tempfile::tempfile()?;
        fd.write_all(data)?;
        fd.rewind()?;
        Ok(fd)
    };
    package.verify_signed(
        pinned(b"abc")?,
        &signature,
        pinned(&packet)?,
        signer.public_key(),
        signed.fingerprint(),
    )?;
    let rotated = TestSigner::with_seed(1_600_000_001).await?;
    let key = rotated
        .client()
        .prepare("Example", SignatureType::Binary, None)
        .await?;
    assert!(
        package
            .verify_signed(
                pinned(b"abc")?,
                &signature,
                pinned(&packet)?,
                rotated.public_key(),
                key.fingerprint()
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn source_rules_follow_the_base_package_but_not_a_generated_sibling() -> Result<()> {
    assert_eq!(base_package(&"lib:python3".parse()?), "lib");
    assert_eq!(base_package(&"_product:foo".parse()?), "_product:foo");
    for suffix in [
        "1.src",
        "1.nosrc",
        "debuginfo-1.x86_64",
        "debugsource-1.x86_64",
    ] {
        let group = group(
            PublishedFormat::RpmMd,
            "x86_64",
            "lib",
            &format!("lib-{suffix}.rpm"),
            "e",
        )?;
        assert!(group.source_sensitive(PublishedFormat::RpmMd), "{suffix}");
    }
    Ok(())
}
