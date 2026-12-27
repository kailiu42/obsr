use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use flate2::Compression;
use flate2::write::GzEncoder;
use obsr_solv::expander::{ExpandProblem, ExpandRequest, Expander};
use obsr_solv::{BinRef, BinaryInfo, DistType, Pool, PrpNotReady, RepoOrder, SolvError};

const BUSYBOX: &str = "busybox-1.37.0-r24.apk";
const BUSYBOX_BINSH: &str = "busybox-binsh-1.37.0-r24.apk";
const APK_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/difftest/corpus");

struct FixtureDirectory(std::path::PathBuf);

impl FixtureDirectory {
    fn new() -> Self {
        (0..)
            .find_map(|attempt| {
                let dir = std::env::temp_dir().join(format!(
                    "obsr-solv-repository-{}-{attempt}",
                    std::process::id()
                ));
                match std::fs::create_dir(&dir) {
                    Ok(()) => Some(Self(dir)),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => None,
                    Err(err) => panic!("create fixture directory: {err}"),
                }
            })
            .expect("create fixture directory")
    }
}

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn package(name: &str, version: &str) -> BinaryInfo {
    BinaryInfo {
        name: name.into(),
        arch: "noarch".into(),
        version: version.into(),
        ..BinaryInfo::default()
    }
}

#[test]
fn repository_cache_preserves_bssolv_package_fields() {
    let mut pool = Pool::new();
    let pkg = BinaryInfo {
        epoch: Some("2".into()),
        release: Some("3".into()),
        source: Some("utility-src".into()),
        path: Some("sub/utility.rpm".into()),
        id: Some("cache:5".into()),
        hdrmd5: Some("0123456789abcdef0123456789abcdef".into()),
        annotation: Some("bootstrap".into()),
        provides: vec!["virtual-utility".into()],
        requires: vec!["runtime >= 1".into()],
        ..package("utility", "4")
    };
    let repo = pool
        .repo_from_data("project/repo", std::slice::from_ref(&pkg))
        .expect("import package");
    let mut cache = Vec::new();
    pool.write_solv(repo, &mut cache).expect("write repository");

    let mut reader = Pool::new();
    let repo = reader
        .repo_from_solv("copied", &cache)
        .expect("read repository");
    let id = reader.packages(repo).next().expect("one package");
    assert!(pool.pkg(id).is_none(), "package indexes cannot cross pools");
    let package = reader.pkg(id).expect("read package");
    assert_eq!(
        package.full_path("x86_64").as_deref(),
        Some("copied/x86_64/:full/sub/utility.rpm")
    );
    let got = package.data();
    assert_eq!(
        (&got.name, &got.arch, &got.version),
        (&pkg.name, &pkg.arch, &pkg.version)
    );
    assert_eq!(
        (got.epoch, got.release, got.source),
        (pkg.epoch, pkg.release, pkg.source)
    );
    assert_eq!(
        (got.path, got.id, got.hdrmd5),
        (pkg.path, pkg.id, pkg.hdrmd5)
    );
    assert_eq!(got.annotation, pkg.annotation);
    assert_eq!(got.requires, ["runtime >= 1"]);
    assert!(got.provides.iter().any(|dep| dep == "virtual-utility"));
    reader
        .create_whatprovides(RepoOrder::Ordered)
        .expect("provider index");
    assert_eq!(reader.whatprovides("utility >= 2:4-3"), [id]);
}

#[test]
fn bad_solv_cache_does_not_poison_pool() {
    let mut pool = Pool::new();
    let original = pool
        .repo_from_data("good", &[package("keep", "1")])
        .expect("seed");
    assert!(
        pool.repo_from_solv("bad", b"SOLV").is_err(),
        "truncated cache"
    );
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("rebuild index");
    assert_eq!(
        pool.whatprovides("keep"),
        pool.packages(original).collect::<Vec<_>>()
    );
}

#[test]
fn a_bad_dependency_affects_only_the_package_that_requires_it() {
    let mut pool = Pool::new();
    let broken = BinaryInfo {
        requires: vec!["(missing <IF> condition".into()],
        ..package("broken", "1")
    };
    let repo = pool
        .repo_from_data("test", &[broken, package("keep", "1")])
        .expect("load records");
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("build index");
    assert_eq!(
        pool.whatprovides("keep"),
        pool.packages(repo).skip(1).collect::<Vec<_>>()
    );
    let expander = obsr_solv::expander::Expander::new(&mut pool, &Default::default());
    let request = obsr_solv::expander::ExpandRequest::from_args(["broken"]);
    let errors = expander
        .expand(&mut pool, &request)
        .expect_err("selected broken package");
    assert!(errors.iter().any(|err| matches!(
        err,
        obsr_solv::expander::ExpandProblem::BadDependency { .. }
    )));
}

#[test]
fn raw_providers_include_the_rpm_system_capability() {
    let mut pool = Pool::new();
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("empty index");
    let providers = pool.whatprovides("rpmlib(PayloadIsZstd) <= 5.4.18-1");
    assert!(matches!(providers.as_slice(), [id] if id.is_system()));
}

#[test]
fn download_on_demand_cache_cannot_be_used_for_scheduling() {
    let mut native = obsr_solv_sys::Pool::new();
    let id = native.add_repo("remote").expect("create fixture");
    native
        .set_repo_metadata(
            id,
            &obsr_solv_sys::RepoMetadata {
                dod_url: Some("https://example.org/on-demand/"),
                ..obsr_solv_sys::RepoMetadata::default()
            },
        )
        .expect("write fixture metadata");
    native.internalize(id).expect("finalize fixture");
    let cache = native.serialize_repo(id).expect("encode fixture");
    let mut pool = Pool::new();
    let repo = pool
        .repo_from_solv("remote", &cache)
        .expect("inspect remote cache");
    assert!(matches!(
        pool.create_whatprovides(RepoOrder::Ordered),
        Err(SolvError::Unsupported(_))
    ));
    assert!(matches!(
        pool.update_from_bins(repo, Path::new("."), &[]),
        Err(SolvError::Unsupported(_))
    ));
}

#[test]
fn scheduler_sees_local_and_waiting_remote_sources() {
    let mut pool = Pool::new();
    let local = BinaryInfo {
        source: Some("src".into()),
        ..package("local-bin", "1")
    };
    let remote = BinaryInfo {
        source: Some("other-src".into()),
        ..package("remote-bin", "1")
    };
    let r0 = pool
        .repo_from_data("local", &[local, package("shadowed", "1")])
        .expect("local");
    let r1 = pool
        .repo_from_data("remote", &[remote, package("shadowed", "9")])
        .expect("remote");
    let wait = PrpNotReady::from([("remote".into(), BTreeSet::from(["other-src".into()]))]);
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("ordered index");
    let current = pool.prepare_hashes("local", &wait);
    assert_eq!(
        current.depislocal,
        BTreeSet::from(["local-bin".into(), "shadowed".into()])
    );
    assert_eq!(current.notready, BTreeSet::from(["other-src".into()]));
    assert_eq!(current.subpacks["src"], ["local-bin"]);
    assert_eq!(current.dep2src["remote-bin"], "other-src");
    assert_eq!(Some(current.dep2pkg["shadowed"]), pool.packages(r0).nth(1));
    pool.create_whatprovides(RepoOrder::Unordered)
        .expect("unordered index");
    assert_eq!(
        pool.whatprovides("shadowed"),
        [pool.packages(r1).nth(1).expect("remote binary")]
    );
}

#[test]
fn subpacks_normalizes_container_sources_after_native_id_sorting() {
    let mut pool = Pool::new();
    let packages = [
        BinaryInfo {
            source: Some("widget".into()),
            ..package("widget", "1")
        },
        BinaryInfo {
            source: Some("container:widget".into()),
            ..package("container:widget", "1")
        },
    ];
    pool.repo_from_data("local", &packages)
        .expect("load colliding sources");
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("ordered index");
    assert_eq!(
        pool.prepare_hashes("local", &PrpNotReady::default())
            .subpacks["widget"],
        ["container:widget"]
    );
}

#[test]
fn full_snapshots_isolate_formats_before_applying_path_precedence() {
    let binary = |name: &str, version: &str, arch: &str, path: &str| BinaryInfo {
        path: Some(path.into()),
        arch: arch.into(),
        ..package(name, version)
    };
    let mut writer = Pool::new();
    let local = writer
        .repo_from_data(
            "local",
            &[
                binary("tool", "99", "noarch", "tool.rpm"),
                binary("tool", "7", "any", "tool.pkg.tar.zst"),
                binary("tool", "3", "noarch", "tool.apk"),
                binary("debug", "1", "all", "debug.ddeb"),
                binary("source", "1", "noarch", "source.src.rpm"),
                binary("signature", "1", "any", "signature.pkg.tar.zst.sig"),
            ],
        )
        .expect("mixed snapshot from a format transition");
    let parent = writer
        .repo_from_data(
            "parent",
            &[
                binary("tool", "2", "all", "tool.deb"),
                binary("tool", "100", "any", "tool.pkg.tar.xz"),
            ],
        )
        .expect("mixed parent");
    let (local, parent) = (
        writer.solv_bytes(local).expect("local bytes"),
        writer.solv_bytes(parent).expect("parent bytes"),
    );
    for (dist, winner, version) in [
        (DistType::Deb, "parent", "2"),
        (DistType::Arch, "local", "7"),
        (DistType::Apk, "local", "3"),
        (DistType::Rpm, "local", "99"),
    ] {
        let mut reader = Pool::new();
        reader.set_disttype(dist);
        reader.repo_from_full_solv("local", &local).expect("local");
        reader
            .repo_from_full_solv("parent", &parent)
            .expect("parent");
        reader
            .create_whatprovides(RepoOrder::Ordered)
            .expect("index");
        let providers = reader.whatprovides("tool");
        let [selected] = providers.as_slice() else {
            panic!("expected one {dist:?} provider, got {providers:?}");
        };
        let selected = reader.pkg(*selected).expect("selected binary");
        assert_eq!(selected.repo_name(), winner);
        assert_eq!(selected.data().version, version);
        for ignored in ["debug", "source", "signature"] {
            assert!(
                reader.whatprovides(ignored).is_empty(),
                "{dist:?}: {ignored}"
            );
        }
    }
}

#[test]
fn arch_split_subpackages_use_the_trusted_local_flavored_producer() {
    let mut writer = Pool::new();
    let local = writer
        .repo_from_data(
            "local",
            &[
                package("widget-manual", "2"),
                package("widget-cli", "2"),
                package("upload", "1"),
            ],
        )
        .expect("local packages");
    let remote = writer
        .repo_from_data("remote", &[package("widget-extras", "2")])
        .expect("remote package");
    let local_owners: Vec<_> = writer
        .packages(local)
        .take(2)
        .map(|id| (id, "container:tools"))
        .collect();
    let remote_id = writer.packages(remote).next().expect("remote split");
    writer
        .set_repo_producers(local, local_owners)
        .expect("local ownership");
    writer
        .set_repo_producers(remote, [(remote_id, "container:tools")])
        .expect("remote ownership");

    let mut reader = Pool::new();
    reader.set_disttype(DistType::Arch);
    for (name, repo) in [("local", local), ("remote", remote)] {
        let bytes = writer.solv_bytes(repo).expect("serialize ownership");
        reader.repo_from_solv(name, &bytes).expect("load ownership");
    }
    reader
        .create_whatprovides(RepoOrder::Ordered)
        .expect("index");
    let hashes = reader.prepare_full_hashes("local", &PrpNotReady::default());
    assert_eq!(hashes.subpacks.len(), 1);
    assert_eq!(
        hashes.subpacks["container:tools"],
        ["widget-cli", "widget-manual"]
    );
    assert_eq!(
        reader
            .pkg(hashes.dep2pkg["widget-cli"])
            .expect("split")
            .data()
            .source,
        None,
        "trusted ownership does not edit the binary's physical source header"
    );
}

#[test]
fn apk_v2_headers_supply_native_and_noarch_fuzzy_providers() {
    let mut writer = Pool::new();
    writer.set_disttype(DistType::Apk);
    let repo = writer
        .repo_from_bins(
            "local",
            Path::new(APK_FIXTURES),
            &[BUSYBOX, BUSYBOX_BINSH].map(|name| BinRef {
                path: Path::new(name),
                id: name,
            }),
        )
        .expect("read Alpine APK v2 headers");
    let mut reader = Pool::new();
    reader.set_disttype(DistType::Apk);
    reader
        .repo_from_full_solv(
            "local",
            &writer.solv_bytes(repo).expect("serialize headers"),
        )
        .expect("load APK snapshot");
    reader
        .repo_from_data(
            "runtime",
            &[
                BinaryInfo {
                    provides: vec!["so:libc.musl-x86_64.so.1".into()],
                    ..package("musl", "1.2.5")
                },
                BinaryInfo {
                    conflicts: vec!["cmd:sh = ~1.37".into()],
                    ..package("other-shell", "1")
                },
            ],
        )
        .expect("load runtime dependencies");
    reader
        .create_whatprovides(RepoOrder::Ordered)
        .expect("index providers");
    for (query, binary, arch) in [
        ("cmd:busybox = ~1.37", "busybox", "x86_64"),
        ("cmd:sh = ~1.37", "busybox-binsh", "noarch"),
    ] {
        let providers = reader.whatprovides(query);
        let [id] = providers.as_slice() else {
            panic!("{query}: expected one provider, got {providers:?}");
        };
        let pkg = reader.pkg(*id).expect("provider");
        assert_eq!(
            (pkg.name(), pkg.arch(), pkg.source_name()),
            (binary, arch, "busybox")
        );
    }
    assert!(reader.whatprovides("cmd:sh = ~1.3").is_empty());
    assert!(reader.whatprovides("cmd:sh = 1.37").is_empty());

    let config = Default::default();
    let expander = Expander::new(&mut reader, &config);
    for dependency in ["cmd:sh~1.37", "cmd:sh=~1.37", "cmd:sh<~1.37"] {
        let mut packages = expander
            .expand(&mut reader, &ExpandRequest::from_args([dependency]))
            .expect("resolve fuzzy APK requirement")
            .packages;
        packages.sort_unstable();
        assert_eq!(packages, ["busybox", "busybox-binsh", "musl"]);
    }
    let problems = expander
        .expand(
            &mut reader,
            &ExpandRequest::from_args(["busybox-binsh~1.37", "other-shell"]),
        )
        .expect_err("a fuzzy conflict excludes the selected command provider");
    assert!(
        problems.iter().any(|problem| matches!(
            problem,
            ExpandProblem::Conflict { other, .. } if other == "busybox-binsh"
        )),
        "{problems:?}"
    );
    let problems = expander
        .expand(&mut reader, &ExpandRequest::from_args(["cmd:sh~"]))
        .expect_err("missing fuzzy version is not a wildcard");
    assert!(matches!(
        problems.as_slice(),
        [ExpandProblem::BadDependency { .. }]
    ));
}

#[test]
fn apk_full_snapshots_keep_remote_origin_and_group_only_local_catalog_owners() {
    let apk = |name: &str, origin: &str| BinaryInfo {
        source: Some(origin.into()),
        ..package(name, "1")
    };
    let mut pool = Pool::new();
    pool.set_disttype(DistType::Apk);
    let local = pool
        .repo_from_data(
            "local",
            &[
                apk("manual", "local-origin"),
                apk("upload", "upload-origin"),
            ],
        )
        .expect("local packages");
    let remote = pool
        .repo_from_data("remote", &[apk("extras", "remote-origin")])
        .expect("remote package");
    let manual = pool.packages(local).next().expect("manual");
    let extras = pool.packages(remote).next().expect("extras");
    pool.set_repo_producers(local, [(manual, "package:flavor")])
        .expect("local owner");
    pool.set_repo_producers(remote, [(extras, "package:flavor")])
        .expect("remote owner");
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("index providers");
    let waiting = PrpNotReady::from([("remote".into(), BTreeSet::from(["remote-origin".into()]))]);
    let hashes = pool.prepare_full_hashes("local", &waiting);
    assert_eq!(hashes.dep2src["manual"], "package:flavor");
    assert_eq!(hashes.dep2src["upload"], "upload-origin");
    assert_eq!(hashes.dep2src["extras"], "remote-origin");
    assert_eq!(hashes.notready, BTreeSet::from(["remote-origin".into()]));
    assert_eq!(hashes.subpacks.len(), 1);
    assert_eq!(hashes.subpacks["package:flavor"], ["manual"]);
    assert_eq!(
        pool.prepare_hashes("local", &waiting).dep2src["manual"],
        "local-origin"
    );
}

#[test]
fn apk_v2_ingestion_rejects_bad_control_and_keeps_repository_on_failed_update() {
    let fixtures = FixtureDirectory::new();
    let dir = &fixtures.0;
    let apk = include_bytes!("../difftest/corpus/busybox-binsh-1.37.0-r24.apk");
    // First two gzip members of this pinned fixture: 725 signature bytes,
    // then 561 control bytes. Header ingestion does not inspect the payload.
    let control_end = 725 + 561;
    let mut unreadable_payload = apk[..control_end].to_vec();
    unreadable_payload.extend_from_slice(b"not a gzip payload");
    std::fs::write(dir.join(BUSYBOX_BINSH), unreadable_payload).expect("write header");
    let original = BinRef {
        path: Path::new(BUSYBOX_BINSH),
        id: "original",
    };
    let mut pool = Pool::new();
    pool.set_disttype(DistType::Apk);
    let repo = pool
        .repo_from_bins("apk", dir, &[original])
        .expect("read intact header");
    let original_id = pool.packages(repo).next().expect("original binary");
    let mut bad_control = apk[..control_end].to_vec();
    bad_control[control_end - 8] ^= 1; // gzip control CRC
    for (bad, explanation) in [
        (&b"ADB.foo"[..], "APK v3 (ADB) is unsupported"),
        (&apk[..control_end - 1], "malformed APK v2 header"),
        (&bad_control, "malformed APK v2 header"),
        (&b"not an apk"[..], "malformed APK v2 header"),
    ] {
        std::fs::write(dir.join(BUSYBOX_BINSH), bad).expect("write invalid replacement");
        let replacement = BinRef {
            id: "changed",
            ..original
        };
        let error = pool
            .repo_from_bins("bad", dir, &[replacement])
            .expect_err("invalid header on initial load");
        assert!(error.to_string().contains(explanation), "{error}");
        let error = pool
            .update_from_bins(repo, dir, &[replacement])
            .expect_err("invalid header on replacement");
        assert!(error.to_string().contains(explanation), "{error}");
        assert_eq!(pool.packages(repo).collect::<Vec<_>>(), [original_id]);
        assert_eq!(
            pool.pkg(original_id).expect("retained binary").build_id(),
            Some("original")
        );
    }
}

fn apk_header_fixture(name: &str, requirements: &[&str]) -> Vec<u8> {
    let mut pkginfo = format!("pkgname = {name}\npkgver = 1-r0\narch = noarch\n");
    for requirement in requirements {
        writeln!(pkginfo, "depend = {requirement}").expect("format APK requirement");
    }

    let mut header = [0_u8; 512];
    header[..8].copy_from_slice(b".PKGINFO");
    header[100..108].copy_from_slice(b"0000644\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", pkginfo.len()).as_bytes());
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\x0000");
    let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());

    // Header ingestion skips the first gzip member and reads only the control member.
    let signatures = GzEncoder::new(Vec::new(), Compression::fast());
    let bytes = signatures.finish().expect("finish empty signature member");
    let mut control = GzEncoder::new(bytes, Compression::fast());
    control.write_all(&header).expect("write APK tar header");
    control
        .write_all(pkginfo.as_bytes())
        .expect("write .PKGINFO");
    let padding = (512 - pkginfo.len() % 512) % 512;
    control
        .write_all(&[0; 512][..padding])
        .expect("pad tar entry");
    control.finish().expect("finish APK control member")
}

#[test]
fn apk_requirement_order_follows_bssolv_update_history() {
    let fixtures = FixtureDirectory::new();
    let dir = &fixtures.0;
    let [consumer, alpha, zeta] = [
        (
            "consumer",
            "consumer-1-r0.apk",
            &["zeta=1-r0", "alpha=1-r0", "zeta=1-r0"][..],
        ),
        ("alpha", "alpha-1-r0.apk", &[]),
        ("zeta", "zeta-1-r0.apk", &[]),
    ]
    .map(|(name, filename, requirements)| {
        let path = Path::new(filename);
        std::fs::write(dir.join(path), apk_header_fixture(name, requirements))
            .expect("write APK header fixture");
        BinRef { path, id: name }
    });

    let mut initial = Pool::new();
    initial.set_disttype(DistType::Apk);
    let repo = initial.repo_from_bins("apk", dir, &[]).expect("empty repo");
    let empty = initial.solv_bytes(repo).expect("empty APK cache");
    let config = Default::default();

    for (history, bins, snapshot_sizes, expected) in [
        (
            "consumer first, one update",
            [consumer, alpha, zeta],
            &[3][..],
            ["consumer", "zeta", "alpha"],
        ),
        (
            "consumer first, three updates",
            [consumer, alpha, zeta],
            &[1, 2, 3],
            ["consumer", "alpha", "zeta"],
        ),
        (
            "alpha first, one update",
            [alpha, consumer, zeta],
            &[3],
            ["consumer", "alpha", "zeta"],
        ),
    ] {
        // Each update gets a fresh pool, just like reopening a persisted :full cache.
        let mut cache = None;
        for &size in snapshot_sizes {
            let mut pool = Pool::new();
            pool.set_disttype(DistType::Apk);
            let repo = pool
                .repo_from_solv("apk", cache.as_deref().unwrap_or(&empty))
                .expect("load APK cache");
            pool.update_from_bins(repo, dir, &bins[..size])
                .expect("update APK cache");
            cache = Some(pool.solv_bytes(repo).expect("persist APK cache"));
        }

        let mut reader = Pool::new();
        reader.set_disttype(DistType::Apk);
        reader
            .repo_from_solv("apk", &cache.expect("updated APK cache"))
            .expect("load final APK cache");
        reader
            .create_whatprovides(RepoOrder::Ordered)
            .expect("index APK providers");
        let expander = Expander::new(&mut reader, &config);
        let result = expander
            .expand(&mut reader, &ExpandRequest::from_args(["consumer"]))
            .expect("expand APK requirements");
        assert_eq!(result.packages, expected, "{history}");
    }
}

fn deb_fixture(name: &str, version: &str) -> Vec<u8> {
    // A Debian package's control.tar is sufficient to import its package header.
    let control = format!(
        "Package: {name}\nVersion: {version}\nArchitecture: all\nMulti-Arch: allowed\nMaintainer: Test <example@example.org>\nDescription: fixture\n"
    );
    let mut tar = vec![0_u8; 2048];
    tar[..9].copy_from_slice(b"./control");
    tar[100..108].copy_from_slice(b"0000644\0");
    tar[124..136].copy_from_slice(format!("{:011o}\0", control.len()).as_bytes());
    tar[148..156].fill(b' ');
    tar[156] = b'0';
    tar[257..265].copy_from_slice(b"ustar\0\x30\x30");
    let sum: u32 = tar[..512].iter().map(|&b| u32::from(b)).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar[512..512 + control.len()].copy_from_slice(control.as_bytes());

    let mut archive = b"!<arch>\n".to_vec();
    for (file, data) in [
        ("debian-binary", b"2.0\n".as_slice()),
        ("control.tar", &tar),
    ] {
        let mut header = String::new();
        writeln!(
            header,
            "{file:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`",
            0,
            0,
            0,
            100644,
            data.len()
        )
        .expect("format member header");
        archive.extend_from_slice(header.as_bytes());
        archive.extend_from_slice(data);
        if data.len() % 2 != 0 {
            archive.push(b'\n');
        }
    }
    archive
}

#[test]
fn updates_reuse_unchanged_headers_and_keep_old_package_on_io_failure() {
    let cleanup = FixtureDirectory::new();
    let dir = &cleanup.0;
    let binary = Path::new("utility.deb");
    let skipped = BinRef {
        path: Path::new("ignore.src.rpm"),
        id: "ignored",
    };
    std::fs::write(dir.join(binary), deb_fixture("utility", "1")).expect("write fixture");
    let mut pool = Pool::new();
    pool.set_disttype(DistType::Deb);
    let orig = BinRef {
        path: binary,
        id: "first",
    };
    let repo = pool
        .repo_from_bins("linux", dir, &[orig, skipped])
        .expect("import Debian header");
    let id = pool.packages(repo).next().expect("first package");
    assert_eq!(
        pool.pkg(id).expect("package").data().id.as_deref(),
        Some("first")
    );

    std::fs::remove_file(dir.join(binary)).expect("remove header");
    assert!(
        !pool
            .update_from_bins(repo, dir, &[orig])
            .expect("do not reopen unchanged package")
    );
    let replacement = BinRef {
        path: binary,
        id: "replacement",
    };
    let another = Path::new("another.deb");
    std::fs::write(dir.join(another), deb_fixture("another", "1")).expect("second header");
    let first_successful = BinRef {
        path: another,
        id: "temporary",
    };
    assert!(
        pool.update_from_bins(repo, dir, &[first_successful, replacement])
            .is_err(),
        "missing changed header after another import succeeded"
    );
    pool.write_solv(repo, &mut Vec::new())
        .expect("rollback leaves old cache writable");
    let outside = BinRef {
        path: Path::new("../other.deb"),
        id: "outside",
    };
    assert!(matches!(
        pool.update_from_bins(repo, dir, &[outside]),
        Err(SolvError::ArtifactPath(_))
    ));
    let link = BinRef {
        path: Path::new("binary.obsbinlnk"),
        id: "link",
    };
    assert!(matches!(
        pool.update_from_bins(repo, dir, &[link]),
        Err(SolvError::Unsupported(_))
    ));
    assert_eq!(pool.packages(repo).collect::<Vec<_>>(), [id]);

    std::fs::write(dir.join(binary), deb_fixture("utility", "2")).expect("write replacement");
    assert!(
        pool.update_from_bins(repo, dir, &[replacement])
            .expect("replace header")
    );
    assert!(
        pool.pkg(id).is_none(),
        "stale package identity cannot access replacement"
    );
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("index replacement");
    assert_eq!(pool.whatprovides("utility >= 2").len(), 1);
    assert!(pool.whatprovides("utility < 2").is_empty());

    // Multi-Arch is obtained from the physical DEB, then used by a fresh
    // scheduler pool after serializing the incremental repository update.
    let bytes = pool.solv_bytes(repo).expect("updated repo bytes");
    let mut reader = Pool::new();
    reader.set_disttype(DistType::Deb);
    reader
        .repo_from_full_solv("linux", &bytes)
        .expect("snapshot");
    reader
        .create_whatprovides(RepoOrder::Ordered)
        .expect("index");
    let expander = Expander::new(&mut reader, &Default::default());
    let result = expander
        .expand(
            &mut reader,
            &ExpandRequest::from_args(["--extractnative--", "utility:any"]),
        )
        .expect("native package from physical Multi-Arch");
    assert!(result.packages.is_empty());
    assert_eq!(result.native, ["utility:any"]);
}

#[test]
fn truncated_zstd_arch_package_is_rejected_instead_of_hanging() {
    // libsolv 0.7.42 loops forever reading a .zst stream that ends inside a frame
    // (fuzzer reproducer: a single byte).
    let dir = std::env::temp_dir().join(format!("obsr-solv-zstd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create fixture directory");
    // An empty zstd frame: magic, single-segment header with content size 0, and one
    // empty last raw block.
    let complete: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00];
    let mut errors = Vec::new();
    for (name, bytes) in [
        ("one-byte.pkg.tar.zst", &b"Y"[..]),
        ("cut.pkg.tar.zst", &complete[..complete.len() - 1]),
        ("empty-frame.pkg.tar.zst", complete),
    ] {
        std::fs::write(dir.join(name), bytes).expect("write fixture");
        let mut pool = Pool::new();
        pool.set_disttype(DistType::Arch);
        let bin = BinRef {
            path: Path::new(name),
            id: name,
        };
        let error = pool
            .repo_from_bins("arch", &dir, &[bin])
            .expect_err("no .PKGINFO in any fixture");
        errors.push(error.to_string());
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        errors[0].contains("truncated or corrupt zstd"),
        "{errors:?}"
    );
    assert!(
        errors[1].contains("truncated or corrupt zstd"),
        "{errors:?}"
    );
    assert!(errors[2].contains("not an arch package"), "{errors:?}");
}

fn rpm_lead_and_header_intro(cnt: u32, dsize: u32) -> Vec<u8> {
    let mut bytes = vec![0_u8; 96 + 16];
    bytes[..4].copy_from_slice(&0xedab_eedb_u32.to_be_bytes());
    bytes[78] = 0;
    bytes[79] = 5; // RPM v5 signature header
    bytes[96..100].copy_from_slice(&0x8ead_e801_u32.to_be_bytes());
    bytes[104..108].copy_from_slice(&cnt.to_be_bytes());
    bytes[108..112].copy_from_slice(&dsize.to_be_bytes());
    bytes
}

fn rpm_header_intro(magic: u32, cnt: u32, dsize: u32) -> [u8; 16] {
    let mut intro = [0_u8; 16];
    intro[..4].copy_from_slice(&magic.to_be_bytes());
    intro[8..12].copy_from_slice(&cnt.to_be_bytes());
    intro[12..16].copy_from_slice(&dsize.to_be_bytes());
    intro
}

fn minimal_valid_rpm(name: &str, version: &str, release: &str, arch: &str) -> Vec<u8> {
    let mut rpm = rpm_lead_and_header_intro(1, 0);
    // Minimal 1-entry signature header body (16 bytes, 8-byte aligned).
    rpm.extend_from_slice(&[0_u8; 16]);

    // Minimal main header with NAME (1000), VERSION (1001), RELEASE (1002), ARCH (1022).
    let mut store = Vec::new();
    let mut index = Vec::new();
    for (tag, value) in [
        (1000_u32, name),
        (1001_u32, version),
        (1002_u32, release),
        (1022_u32, arch),
    ] {
        let offset = u32::try_from(store.len()).expect("header store offset");
        store.extend_from_slice(value.as_bytes());
        store.push(0);
        index.extend_from_slice(&tag.to_be_bytes());
        index.extend_from_slice(&6_u32.to_be_bytes()); // RPM_STRING_TYPE
        index.extend_from_slice(&offset.to_be_bytes());
        index.extend_from_slice(&1_u32.to_be_bytes());
    }
    let store_len = u32::try_from(store.len()).expect("header store length");
    rpm.extend_from_slice(&rpm_header_intro(0x8ead_e801, 4, store_len));
    rpm.extend_from_slice(&index);
    rpm.extend_from_slice(&store);
    rpm
}

#[test]
fn malformed_rpm_headers_are_rejected_without_leaking_or_poisoning_pool() {
    let fixtures = FixtureDirectory::new();
    let dir = &fixtures.0;

    let mut zero_len_sig = rpm_lead_and_header_intro(0, 0);
    zero_len_sig.extend_from_slice(&[0_u8; 32]);

    let mut truncated_sig = rpm_lead_and_header_intro(1, 0);
    truncated_sig.extend_from_slice(&[0_u8; 8]);

    let valid_sig = {
        let mut bytes = rpm_lead_and_header_intro(1, 0);
        bytes.extend_from_slice(&[0_u8; 16]);
        bytes
    };

    let mut truncated_main_intro = valid_sig.clone();
    truncated_main_intro.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);

    let mut bad_main_magic = valid_sig.clone();
    bad_main_magic.extend_from_slice(&rpm_header_intro(0x0000_0000, 1, 8));

    let mut main_cnt_overflow = valid_sig.clone();
    main_cnt_overflow.extend_from_slice(&rpm_header_intro(0x8ead_e801, 0x10000, 0));

    let mut main_dsize_overflow = valid_sig.clone();
    main_dsize_overflow.extend_from_slice(&rpm_header_intro(0x8ead_e801, 1, 0x1000_0000));

    let mut truncated_main_body = valid_sig;
    truncated_main_body.extend_from_slice(&rpm_header_intro(0x8ead_e801, 1, 8));
    truncated_main_body.extend_from_slice(&[0_u8; 4]);

    let mut pool = Pool::new();
    pool.set_disttype(DistType::Rpm);

    for (name, bytes) in [
        ("zero-len-sig.rpm", zero_len_sig),
        ("truncated-sig.rpm", truncated_sig),
        ("truncated-main-intro.rpm", truncated_main_intro),
        ("bad-main-magic.rpm", bad_main_magic),
        ("main-cnt-overflow.rpm", main_cnt_overflow),
        ("main-dsize-overflow.rpm", main_dsize_overflow),
        ("truncated-main-body.rpm", truncated_main_body),
    ] {
        std::fs::write(dir.join(name), bytes).expect("write malformed rpm");
        let bin = BinRef {
            path: Path::new(name),
            id: name,
        };
        assert!(
            pool.repo_from_bins("bad", dir, &[bin]).is_err(),
            "{name} should be rejected"
        );
    }

    let valid_name = "demo-1.0-1.noarch.rpm";
    std::fs::write(
        dir.join(valid_name),
        minimal_valid_rpm("demo", "1.0", "1", "noarch"),
    )
    .expect("write valid minimal rpm");
    let repo = pool
        .repo_from_bins(
            "good",
            dir,
            &[BinRef {
                path: Path::new(valid_name),
                id: "valid",
            }],
        )
        .expect("pool remains usable after rejected rpm headers");
    let ids: Vec<_> = pool.packages(repo).collect();
    assert_eq!(ids.len(), 1);
    let data = pool.pkg(ids[0]).expect("imported rpm").data();
    assert_eq!(
        (
            data.name.as_str(),
            data.version.as_str(),
            data.release.as_deref(),
            data.arch.as_str()
        ),
        ("demo", "1.0", Some("1"), "noarch")
    );
}
