#[expect(
    dead_code,
    reason = "the other scenario suites use additional fixture helpers"
)]
mod common;

use std::path::Path;

use anyhow::{Context, Result};
use common::{ARCH, Fixture, HDR, NEW_SOURCE, REPO, binary, newc};
use obsr_buildrecipe::prjconf::RepositoryFormat;
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_model::{
    types::{BuildOutcome, MultibuildName, PackageCode},
    xml::{self, BuildInfo, buildinfo::BuildDependency},
};
use obsr_solv::{BinRef, BinaryInfo, DistType, Pool};
use obsr_storage_client::buildinfo::proto::{GetBuildInfoRequest, get_build_info_request::Subject};

const ROOT: &str = "AlpineRoot";
const INPUTS: &str = "AlpineInputs";
const APP: &str = "app";
const SERVICE: &str = "<services/>";
const SERVICE_RECIPE: &str = "_service:generated:APKBUILD";
const BUSYBOX_HDR: &str = "1a14a4e11916eec2f491772273b6c820";
const BINSH_HDR: &str = "68da2315549125ed1316d027f55e8150";
const COREUTILS_HDR: &str = "333651752fc9226a5c9996bcbc4e6086";
const CHANGED_HDR: &str = "fedcba9876543210fedcba9876543210";

const APKBUILD: &str = r#"pkgname=app
pkgrel=7
pkgver="2.$pkgrel"
arch="noarch"
depends="busybox>=1.37.0-r24 busybox-binsh~1.37"
options="!check"
checkdepends="must-not-install-check-tools"
subpackages="$pkgname-tools:tools:noarch $pkgname-doc"
"#;

const TARGETS: &str = r#"
projects:
  RpmInputs:
    config: "Type: spec"
    binaries:
      busybox: { version: "99", provides: ["busybox = 99-2"] }
      rpm-only: {}
  AlpineInputs:
    config: |
      Type: apk
      Repotype: apk
  AlpineRoot:
    config: |
      Type: apk
      Repotype: apk
      Preinstall: busybox
      VMinstall: busybox busybox-binsh
      Runscripts: busybox
      Support: coreutils app-tools app-published
      Release: fallback apk:<CI_CNT>.apk.<B_CNT>
    paths: [RpmInputs, AlpineInputs]
    binaries:
      app-published: { source: app, arch: noarch, release: r0 }
    packages:
      app: {}
      missing:
        files:
          APKBUILD: |
            pkgname=missing
            pkgver=1
            depends="rpm-only"
      conflict:
        files:
          APKBUILD: |
            pkgname=conflict
            pkgver=1
            depends="busybox-binsh !busybox-binsh"
"#;

fn alpine_headers() -> Result<Vec<BinaryInfo>> {
    const PACKAGES: [(&str, &str); 3] = [
        ("busybox-1.37.0-r24.apk", BUSYBOX_HDR),
        ("busybox-binsh-1.37.0-r24.apk", BINSH_HDR),
        ("coreutils-9.7-r1.apk", COREUTILS_HDR),
    ];
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../obsr-solv/difftest/corpus");
    let bins = PACKAGES.map(|(path, hdr)| BinRef {
        path: Path::new(path),
        id: hdr,
    });
    let mut pool = Pool::new();
    pool.set_disttype(DistType::Apk);
    let repo = pool.repo_from_bins(INPUTS, &corpus, &bins)?;
    let mut headers = pool
        .packages(repo)
        .map(|id| {
            let mut header = pool.pkg(id).context("imported APK header")?.data();
            assert_eq!(header.hdrmd5, header.id.take(), "OBS .PKGINFO checksum");
            if header.source.is_none() {
                // libsolv uses a void source field for an APK whose origin is its name.
                header.source = Some(header.name.clone());
            }
            Ok(header)
        })
        .collect::<Result<Vec<_>>>()?;

    // The corpus isn't an installable distribution. Supply only the external
    // prerequisites missing from it; never replace BusyBox or Coreutils metadata.
    let mut libc = binary("apk-libc", "apk-libc", HDR);
    libc.release = Some("r0".into());
    libc.provides.push("so:libc.musl-x86_64.so.1".into());
    let mut runtime = binary("apk-coreutils-runtime", "apk-coreutils-runtime", HDR);
    runtime.release = Some("r0".into());
    runtime.provides.extend(
        [
            "coreutils-env = 9.7-r1",
            "coreutils-fmt = 9.7-r1",
            "coreutils-sha512sum = 9.7-r1",
            "so:libacl.so.1",
            "so:libattr.so.1",
            "so:libcrypto.so.3",
            "so:libutmps.so.0.1",
        ]
        .map(str::to_owned),
    );
    let mut same_origin = binary("app-tools", APP, HDR);
    same_origin.release = Some("r0".into());
    headers.extend([libc, runtime, same_origin]);
    Ok(headers)
}

fn request(package: &str, upload: Option<Vec<u8>>) -> GetBuildInfoRequest {
    GetBuildInfoRequest {
        project: ROOT.into(),
        repository: REPO.into(),
        arch: ARCH.into(),
        subject: Some(Subject::Package(package.into())),
        upload,
        ..Default::default()
    }
}

#[derive(Clone, Copy)]
enum View {
    Public,
    AnonymousPost,
    Job,
}

fn assert_dependencies(info: &BuildInfo, view: View, binsh: &str, coreutils: &str) -> Result<()> {
    // Source-derived oracle, not an OBS live comparison: OBS d0db5019
    // BSSched/BuildJob.pm chooses install flags and BSRepServer/BuildInfo.pm
    // fixes up public XML. obs-build a1d70618 Build.pm:get_deps excludes bare
    // Preinstall/Support tokens unless explicitly named: the qualified busybox
    // request resolves it for installation but doesn't make it a metadata input.
    // Build::Apk::parse translates ~ to =~. The reference provider relation and
    // diagnostic spellings are in the BSSolv/libsolv pins in difftest/oracle.
    let bdep = |name, source, version, release, arch, checksum, flags| {
        // The on-disk jobs additionally pin OBSR's catalog producer and filename.
        let pin = match view {
            View::Public | View::AnonymousPost => String::new(),
            View::Job => format!(
                r#" package="{source}" repoarch="{ARCH}" binary="{name}-{version}-{release}.apk""#
            ),
        };
        format!(
            r#"<bdep name="{name}" version="{version}" release="{release}" arch="{arch}" hdrmd5="{checksum}" project="{INPUTS}" repository="{REPO}" {flags}{pin}/>"#
        )
    };
    let uses_app_tools = !matches!(view, View::AnonymousPost);
    let app_tools = if uses_app_tools {
        bdep("app-tools", APP, "1", "r0", ARCH, HDR, r#"notmeta="1""#)
    } else {
        String::new()
    };
    let expected: BuildInfo = xml::from_str(&format!(
        "<buildinfo>{}{}{app_tools}{}{}{}</buildinfo>",
        bdep(
            "apk-coreutils-runtime",
            "apk-coreutils-runtime",
            "1",
            "r0",
            ARCH,
            HDR,
            r#"notmeta="1""#,
        ),
        bdep("apk-libc", "apk-libc", "1", "r0", ARCH, HDR, ""),
        bdep(
            "busybox",
            "busybox",
            "1.37.0",
            "r24",
            ARCH,
            BUSYBOX_HDR,
            r#"preinstall="1" vminstall="1" runscripts="1" notmeta="1""#,
        ),
        bdep(
            "busybox-binsh",
            "busybox",
            "1.37.0",
            "r24",
            "noarch",
            binsh,
            r#"vminstall="1""#,
        ),
        bdep(
            "coreutils",
            "coreutils",
            "9.7",
            "r1",
            ARCH,
            coreutils,
            r#"notmeta="1""#,
        ),
    ))?;
    let sorted = |deps: &[BuildDependency]| {
        let mut sorted = deps.to_vec();
        sorted.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        sorted
    };
    assert_eq!(
        sorted(&info.build_dependencies),
        expected.build_dependencies,
        "resolved Alpine dependencies, install flags, and binary provenance"
    );
    let expected_order = ["busybox", "busybox-binsh", "apk-libc", "coreutils"]
        .into_iter()
        .chain(uses_app_tools.then_some("app-tools"))
        .chain(["apk-coreutils-runtime"])
        .collect::<Vec<_>>();
    assert_eq!(
        info.build_dependencies
            .iter()
            .filter_map(|dep| dep.name.as_deref())
            .collect::<Vec<_>>(),
        expected_order,
        "bdeps retain preinstall, VM, tracked, then build-only order"
    );
    Ok(())
}

async fn job(fixture: &Fixture, reason: &str) -> Result<BuildInfo> {
    let (buildinfo, meta): (String, String) = sqlx::query_as(
        "SELECT buildinfo, meta FROM build_jobs
         WHERE repository_id = $1 AND package_name = $2 AND state = 'scheduled'",
    )
    .bind(fixture.target(ROOT).target.repository_id)
    .bind(APP)
    .fetch_one(fixture.pool())
    .await?;
    let info: BuildInfo = xml::from_str(&buildinfo)?;
    assert_eq!(info.reason.as_deref(), Some(reason));
    assert_eq!(
        info.srcmd5.as_ref().map(|md5| md5.as_str()),
        Some(NEW_SOURCE)
    );
    assert_eq!(info.file.as_deref(), Some(SERVICE_RECIPE));
    assert_eq!(info.specfile, None);
    assert_eq!(info.versrel.as_deref(), Some("2.7-2"));
    assert_eq!(info.subpackages, ["app-published"]);
    assert!(
        meta.contains("busybox-binsh"),
        "tracked noarch split must enter job metadata"
    );
    assert!(
        !meta.contains("coreutils") && !meta.contains("app-tools"),
        "pure Support must stay out of job metadata"
    );
    Ok(info)
}

#[tokio::test]
async fn alpine_jobs_and_buildinfo_use_only_apk_and_track_build_dependencies() -> Result<()> {
    let mut fixture = Fixture::start_inline(TARGETS).await?;
    let mut tx = fixture.pool().begin().await?;
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(fixture.target(ROOT).project_id),
            &NewSigningKey {
                fingerprint: "1111111111111111111111111111111111111111",
                algorithm: "RSA",
                key_size: 4096,
                user_id: "fixture",
                public_key: "fixture",
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("fixture".into(), vec![1]),
        )
        .await?;
    tx.commit().await?;
    fixture
        .replace_source(
            ROOT,
            APP,
            2,
            NEW_SOURCE,
            &[("_service", SERVICE), (SERVICE_RECIPE, APKBUILD)],
        )
        .await?;
    let mut inputs = alpine_headers()?;
    fixture
        .update_solv_with_format(INPUTS, inputs.iter().cloned(), RepositoryFormat::Apk)
        .await?;

    let info = fixture.checker.buildinfo(request(APP, None)).await?;
    assert_eq!(info.error, None);
    assert_eq!(info.file.as_deref(), Some(SERVICE_RECIPE));
    assert_eq!(info.specfile.as_deref(), Some(SERVICE_RECIPE));
    assert_eq!(info.versrel.as_deref(), Some("2.7-2"));
    assert_eq!(info.release.as_deref(), Some("2.apk.1"));
    assert_eq!(info.subpackages, ["app-published"]);
    assert_dependencies(&info, View::Public, BINSH_HDR, COREUTILS_HDR)?;

    for upload in [
        APKBUILD.as_bytes().to_vec(),
        newc(&[
            ("_service", SERVICE.as_bytes()),
            (SERVICE_RECIPE, APKBUILD.as_bytes()),
        ]),
    ] {
        let info = fixture
            .checker
            .buildinfo(request(APP, Some(upload)))
            .await?;
        assert_eq!(info.error, None);
        assert_eq!(info.file, None);
        assert_eq!(info.specfile, None);
        assert_eq!(info.versrel, None);
        assert_eq!(info.release, None);
        assert_eq!(info.subpackages, ["app", "app-doc", "app-tools"]);
        assert_dependencies(&info, View::Public, BINSH_HDR, COREUTILS_HDR)?;
    }
    // Without parsed splits, POST still displays the legacy origin group.
    // Only anonymous POST uses that group to exclude binary inputs.
    let (no_splits, _) = APKBUILD
        .split_once("subpackages=")
        .context("fixture splits")?;
    for (subject, view) in [
        (Subject::Package(APP.into()), View::Public),
        (
            Subject::RepositoryFlavor(String::new()),
            View::AnonymousPost,
        ),
    ] {
        let info = fixture
            .checker
            .buildinfo(GetBuildInfoRequest {
                subject: Some(subject),
                ..request(APP, Some(no_splits.as_bytes().to_vec()))
            })
            .await?;
        assert_eq!(info.error, None);
        assert_eq!(info.subpackages, ["app-published", "app-tools"]);
        assert_dependencies(&info, view, BINSH_HDR, COREUTILS_HDR)?;
    }
    let errors = [
        ("missing", "nothing provides rpm-only"),
        ("conflict", "busybox-binsh is in conflict"),
    ];
    for (package, error) in errors {
        let info = fixture.checker.buildinfo(request(package, None)).await?;
        assert_eq!(
            info.error,
            Some(format!("unresolvable: {error}")),
            "{package}"
        );
    }
    assert_eq!(fixture.job_count(ROOT).await?, 0);

    let result = fixture.check(ROOT).await?;
    assert_eq!(result.created, 1);
    for (package, error) in errors {
        let name: MultibuildName = package.parse()?;
        let status = &result.state.packstatus.packages[&name];
        assert_eq!(status.code, PackageCode::Unresolvable, "{package}");
        assert_eq!(status.details.as_deref(), Some(error), "{package}");
    }
    let first = job(&fixture, "new build").await?;
    assert_dependencies(&first, View::Job, BINSH_HDR, COREUTILS_HDR)?;
    // The fixture already has outputs; exercise an unchanged result so no new
    // APK artifacts need signing to test the scheduler's next comparison.
    fixture
        .import(fixture.claim(ROOT, APP).await?, BuildOutcome::Unchanged)
        .await?;
    assert_eq!(fixture.check(ROOT).await?.created, 0);

    set_checksum(&mut inputs, "coreutils")?;
    fixture
        .update_solv_with_format(INPUTS, inputs.iter().cloned(), RepositoryFormat::Apk)
        .await?;
    let updated = fixture.checker.buildinfo(request(APP, None)).await?;
    assert_dependencies(&updated, View::Public, BINSH_HDR, CHANGED_HDR)?;
    let result = fixture.check(ROOT).await?;
    assert_eq!(
        result.created, 0,
        "a pure Support update must not trigger rebuild"
    );
    assert_eq!(fixture.job_count(ROOT).await?, 1);

    set_checksum(&mut inputs, "busybox-binsh")?;
    fixture
        .update_solv_with_format(INPUTS, inputs, RepositoryFormat::Apk)
        .await?;
    assert_eq!(fixture.check(ROOT).await?.created, 1);
    assert_eq!(fixture.job_count(ROOT).await?, 2);
    let rebuilt = job(&fixture, "meta change").await?;
    assert_dependencies(&rebuilt, View::Job, CHANGED_HDR, CHANGED_HDR)?;
    fixture.close().await;
    Ok(())
}

fn set_checksum(inputs: &mut [BinaryInfo], name: &str) -> Result<()> {
    inputs
        .iter_mut()
        .find(|header| header.name == name)
        .with_context(|| format!("missing input {name}"))?
        .hdrmd5 = Some(CHANGED_HDR.into());
    Ok(())
}
