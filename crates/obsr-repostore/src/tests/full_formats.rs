use obsr_db::build::binaries::{BinaryOrigin, FullBinary};
use obsr_db::source::meta::{FlagSpec, PackageMetaChildren};
use obsr_db::source::packages::PackageMetaSpec;
use obsr_model::types::{FlagKind, FlagState, Producer};
use obsr_solv::expander::{ExpandRequest, Expander};
use obsr_solv::{BinaryInfo, DistType, RepoOrder};
use obsr_storage_client::sign::openpgp::verify_binary_detached_with_key;
use obsr_storage_client::sign::proto::SignatureType;
use obsr_storage_client::sign::testing::TestSigner;

use super::*;

const DEB: &[u8] = include_bytes!("../../tests/data/fixture.deb");
const ARCH_GZ: &[u8] = include_bytes!("../../tests/data/fixture-1.pkg.tar.gz");
const ARCH_XZ: &[u8] = include_bytes!("../../tests/data/fixture-2.pkg.tar.xz");
const ARCH_ZST: &[u8] = include_bytes!("../../tests/data/fixture-split.pkg.tar.zst");
const ARCH_XZ_FULL: &str = "obsr-fixture-arch.pkg.tar.xz";
const ARCH_GZ_FULL: &str = "obsr-fixture-arch.pkg.tar.gz";
const SPLIT_FULL: &str = "obsr-fixture-split.pkg.tar.zst";

#[tokio::test]
async fn deb_import_preserves_the_header_source_and_multiarch_for_expansion() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await?;
    let lease = import(
        &fixture,
        &[
            ("build-output.deb", DEB),
            ("debug.ddeb", DEB),
            ("source.dsc", b"Format: 3.0 (native)\n"),
            ("package.changes", b"Format: 1.8\n"),
        ],
    )
    .await?;
    let full = catalog(&fixture).await?;
    let [entry] = full.as_slice() else {
        panic!("debug, source, and record files cannot enter :full: {full:?}");
    };
    assert_eq!(entry.name.as_str(), "obsr-fixture-deb.deb");
    assert_eq!(entry.binary.package.as_str(), PACKAGE);
    assert_eq!(entry.binary.file.origin.job_id(), Some(lease.job.id));
    assert_eq!(entry.binary.file.filename.as_str(), "build-output.deb");
    assert_eq!(
        entry.binary.file.sha256,
        file("build-output.deb", DEB).sha256
    );
    let BinaryKind::Package(header) = &entry.binary.file.kind else {
        panic!("the Debian package must have indexed metadata");
    };
    assert_eq!(header.deps.source.as_deref(), Some("deb-header-source"));
    assert_eq!(header.arch.as_str(), "amd64");
    assert_eq!(header.hdrmd5.as_str(), "9f7c69aeb22f5a1affa8b7a91c890549");

    let mut pool = Pool::new();
    pool.set_disttype(DistType::Deb);
    let repo = pool.repo_from_solv("check", &solv_bytes(&fixture).await)?;
    let pkg_id = pool
        .packages(repo)
        .next()
        .context("selected Debian binary")?;
    let pkg = pool.pkg(pkg_id).context("valid package in derived solv")?;
    let data = pkg.data();
    assert_eq!(data.source, header.deps.source);
    assert_eq!(data.epoch.as_deref(), Some("1"));
    assert_eq!(data.version, "2.0~rc1");
    assert_eq!(data.release.as_deref(), Some("3"));
    assert_eq!(data.hdrmd5.as_deref(), Some(header.hdrmd5.as_str()));
    assert_eq!(data.multiarch.as_deref(), Some("allowed"));
    assert_eq!(
        pkg.build_id().map(str::parse::<i64>).transpose()?,
        Some(entry.binary.id)
    );
    assert_eq!(pkg.obs_producer(), None);
    pool.create_whatprovides(RepoOrder::Ordered)?;
    let expander = Expander::new(&mut pool, &Default::default());
    let result = expander
        .expand(
            &mut pool,
            &ExpandRequest::from_args(["--extractnative--", "obsr-fixture-deb:any"]),
        )
        .expect("real :any provider can be extracted as a native dependency");
    assert!(result.packages.is_empty());
    assert_eq!(result.native, ["obsr-fixture-deb:any"]);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn arch_split_owners_and_winner_changes_survive_incremental_and_cold_solv()
-> anyhow::Result<()> {
    let mut fixture = Fixture::start().await?;
    let signer = TestSigner::new().await?;
    let response = send(
        &fixture.app,
        Method::PUT,
        &format!("{REPO_URL}/_repository/upload.pkg.tar.xz"),
        SERVICE,
        &[],
        ARCH_XZ,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let volatile_id = catalog(&fixture).await?[0].binary.id;

    // This producer would sort before the flavored build and the upload.
    let base_package_id = fixture.package_id;
    fixture.package = "a-disabled".parse()?;
    fixture.package_id = disable_current_package(&fixture).await?;
    import_arch(&fixture, &signer, &[("disabled.pkg.tar.xz", ARCH_XZ)]).await?;
    assert_eq!(catalog(&fixture).await?[0].binary.id, volatile_id);

    fixture.package = "pkg:feature".parse()?;
    fixture.package_id = base_package_id;
    let lease = import_arch(
        &fixture,
        &signer,
        &[
            ("older.pkg.tar.gz", ARCH_GZ),
            ("winner.pkg.tar.xz", ARCH_XZ),
            ("split.pkg.tar.zst", ARCH_ZST),
        ],
    )
    .await?;
    let full = catalog(&fixture).await?;
    let [main, split] = full.as_slice() else {
        panic!("exactly one winner and one split output must be selectable: {full:?}");
    };
    for (entry, alias, real, artifact, md5) in [
        (
            main,
            ARCH_XZ_FULL,
            "winner.pkg.tar.xz",
            ARCH_XZ,
            "34167fa4247d6b7cace649e07ef60900",
        ),
        (
            split,
            SPLIT_FULL,
            "split.pkg.tar.zst",
            ARCH_ZST,
            "2aa9e29113e8e778b21328ed6729431e",
        ),
    ] {
        assert_eq!(entry.name.as_str(), alias);
        assert_eq!(entry.binary.package.as_str(), fixture.package.as_str());
        assert_eq!(entry.binary.file.origin.job_id(), Some(lease.job.id));
        assert_eq!(entry.binary.file.filename.as_str(), real);
        assert_eq!(entry.binary.file.sha256, file(real, artifact).sha256);
        let BinaryKind::Package(header) = &entry.binary.file.kind else {
            panic!("Arch archive should be indexed as a binary");
        };
        assert_eq!(header.deps.source, None);
        assert_eq!(header.hdrmd5.as_str(), md5);
        let response = fixture
            .download(&format!("{REPO_URL}/_repository/{alias}"))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(bytes(response).await, artifact);
    }

    let incremental = solv_bytes(&fixture).await;
    let incremental_packages = arch_packages(&incremental)?;
    let [main_package, split_package] = incremental_packages.as_slice() else {
        panic!("the incremental cache must have both split outputs: {incremental_packages:?}");
    };
    for ((package, owner), entry) in [(main_package, main), (split_package, split)] {
        assert_eq!(package.source, None);
        assert_eq!(
            package.id.as_deref().map(str::parse::<i64>).transpose()?,
            Some(entry.binary.id)
        );
        assert_eq!(owner.as_deref(), Some(fixture.package.as_str()));
    }
    let path = RepoLayout::full_solv(fixture.target.repository_id, &fixture.target.arch)?;
    fixture.store.state.volume.remove_file(&path).await?;
    let cold = solv_bytes(&fixture).await;
    assert_eq!(incremental_packages, arch_packages(&cold)?);

    for solv in [&incremental, &cold] {
        let mut pool = Pool::new();
        pool.set_disttype(DistType::Arch);
        pool.repo_from_solv("check", solv)?;
        pool.create_whatprovides(RepoOrder::Ordered)?;
        let hashes = pool.prepare_full_hashes("check", &Default::default());
        assert_eq!(
            hashes.subpacks[fixture.package.as_str()],
            ["obsr-fixture-arch", "obsr-fixture-split"]
        );
        let expander = Expander::new(&mut pool, &Default::default());
        let result = expander
            .expand(&mut pool, &ExpandRequest::from_args(["obsr-fixture-arch"]))
            .expect("Arch package can use its sibling binary");
        assert_eq!(result.packages, ["obsr-fixture-arch", "obsr-fixture-split"]);
    }

    import_arch(&fixture, &signer, &[("older.pkg.tar.gz", ARCH_GZ)]).await?;
    let records = arch_packages(&solv_bytes(&fixture).await)?;
    let [(binary, owner)] = records.as_slice() else {
        panic!("superseded winner and removed split must not stay in solv: {records:?}");
    };
    assert_eq!(binary.path.as_deref(), Some(ARCH_GZ_FULL));
    assert_eq!(binary.version, "1.9");
    assert_eq!(
        binary.hdrmd5.as_deref(),
        Some("650615d852d4b43b3961407496f5a444")
    );
    assert_eq!(owner.as_deref(), Some(fixture.package.as_str()));
    for alias in [ARCH_XZ_FULL, SPLIT_FULL] {
        let response = fixture
            .download(&format!("{REPO_URL}/_repository/{alias}"))
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{alias}");
    }

    let response = send(
        &fixture.app,
        Method::POST,
        &format!("{REPO_URL}/_wipe"),
        SERVICE,
        &[("content-type", "application/json")],
        r#"{"packages":["pkg:feature"]}"#,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let full = catalog(&fixture).await?;
    let [entry] = full.as_slice() else {
        panic!("the eligible upload is the only remaining winner: {full:?}");
    };
    assert_eq!(entry.binary.package, Producer::Volatile);
    assert_eq!(entry.binary.file.origin, BinaryOrigin::Upload);
    assert_eq!(entry.binary.id, volatile_id);
    let records = arch_packages(&solv_bytes(&fixture).await)?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0.path.as_deref(), Some(ARCH_XZ_FULL));
    assert_eq!(records[0].1, None);
    fixture.close().await;
    Ok(())
}

async fn import_arch(
    fixture: &Fixture,
    signer: &TestSigner,
    binaries: &[(&str, &'static [u8])],
) -> anyhow::Result<JobLease> {
    let (lease, _) = signing::import::signed(fixture, signer, binaries).await?;
    assert!(importer::import_package(&fixture.store.state).await?);
    assert_eq!(fixture.state(lease).await?, BuildJobState::Done);
    let mut conn = fixture.db().pool().acquire().await?;
    let results = PgBinaries
        .list_package(&mut conn, &fixture.target, &fixture.package.clone().into())
        .await?;
    drop(conn);
    let key = signer
        .client()
        .prepare(PROJECT, SignatureType::Binary, None)
        .await?;
    for (name, expected) in binaries {
        let package = format!("{REPO_URL}/{}/{name}", fixture.package);
        let response = fixture.download(&package).await;
        assert_eq!(response.status(), StatusCode::OK, "{package}");
        let downloaded = bytes(response).await;
        assert_eq!(&downloaded[..], *expected, "{package}");

        let signature = format!("{name}.sig");
        assert!(
            results.iter().any(|row| {
                row.file.filename.as_str() == signature
                    && row.file.kind == BinaryKind::Other
                    && row.file.origin.job_id() == Some(lease.job.id)
            }),
            "missing winning sidecar {signature}"
        );
        let response = fixture.download(&format!("{package}.sig")).await;
        assert_eq!(response.status(), StatusCode::OK, "{signature}");
        verify_binary_detached_with_key(
            &mut downloaded.as_ref(),
            &bytes(response).await,
            key.public_key(),
        )?;
    }
    Ok(lease)
}

async fn import(fixture: &Fixture, binaries: &[(&str, &'static [u8])]) -> anyhow::Result<JobLease> {
    let lease = fixture.schedule().await?;
    let mut manifest = fixture.stage(lease, binaries).await;
    manifest.extend(
        fixture
            .stage(
                lease,
                &[
                    ("meta", b"0123456789abcdef0123456789abcdef  pkg\n"),
                    ("logfile", b"build ok\n"),
                ],
            )
            .await,
    );
    assert_eq!(
        settlement(
            fixture
                .commit(lease, BuildOutcome::Succeeded, manifest)
                .await
        )
        .await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&fixture.store.state).await?);
    Ok(lease)
}

async fn catalog(fixture: &Fixture) -> anyhow::Result<Vec<FullBinary>> {
    let mut conn = fixture.db().pool().acquire().await?;
    Ok(PgBinaries.list_full(&mut conn, &fixture.target).await?)
}

async fn solv_bytes(fixture: &Fixture) -> Bytes {
    let response = fixture.download(&format!("{REPO_URL}/_full.solv")).await;
    assert_eq!(response.status(), StatusCode::OK);
    bytes(response).await
}

fn arch_packages(bytes: &[u8]) -> anyhow::Result<Vec<(BinaryInfo, Option<String>)>> {
    let mut pool = Pool::new();
    pool.set_disttype(DistType::Arch);
    let repo = pool.repo_from_solv("check", bytes)?;
    let mut packages: Vec<_> = pool
        .packages(repo)
        .map(|id| {
            let package = pool.pkg(id).expect("valid package in derived solv");
            (package.data(), package.obs_producer().map(str::to_owned))
        })
        .collect();
    packages.sort_unstable_by(|(a, _), (b, _)| a.name.cmp(&b.name));
    Ok(packages)
}

async fn disable_current_package(fixture: &Fixture) -> anyhow::Result<i64> {
    let mut tx = fixture.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("fixture project exists")?;
    let package = PgPackages
        .create(&mut tx, project.id, &fixture.package.as_str().parse()?)
        .await?;
    PgPackages
        .replace_meta(
            &mut tx,
            package.id,
            &PackageMetaSpec {
                children: PackageMetaChildren {
                    flags: vec![FlagSpec {
                        kind: FlagKind::UseForBuild,
                        state: FlagState::Disable,
                        repository: Some(REPO.parse()?),
                        arch: Some(ARCH.parse()?),
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await?;
    tx.commit().await?;
    Ok(package.id)
}
