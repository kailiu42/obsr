#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::Result;
use obsr_osc_core::api::ApiClient;
use obsr_osc_core::config::Config;
use obsr_osc_core::local_build::deps::{BuildDependencies, DependencyOptions};
use obsr_osc_core::local_build::recipe::Kind;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tokio::process::Command;
use url::Url;

const RPM: &[u8] = include_bytes!(
    "../../obsr-compat-qa/scenarios/p2/data/osc-build/fixtures/compat-alt-b-1-1.noarch.rpm"
);
const BUILDINFO: &[u8] = br#"<buildinfo>
  <arch>x86_64</arch>
  <bdep name="compat-alt-b" version="1" release="1" arch="noarch" hdrmd5="4e1fc057a7b658cf5ba7cd2bcb640a2f" project="Base" repository="standard"/>
</buildinfo>"#;

fn client(server: &ScriptedServer, dir: &Path) -> Result<(ApiClient, Url)> {
    let uri = server.uri();
    let config = dir.join("oscrc");
    fs::write(
        &config,
        format!(
            "[general]\napiurl={uri}\n[{uri}]\nallow_http=1\noidc_token_store=file\nhttp_retries=0\n"
        ),
    )?;
    let host = Config::load(Some(&config), Some(&uri), &[], None)?.active;
    Ok((
        ApiClient::secondary(host, dir.join("tokens"))?,
        Url::parse(&uri)?,
    ))
}

#[tokio::test]
async fn digest_only_rpm_check_cannot_supply_a_verified_dependency() -> Result<()> {
    const CHILD: &str = "OBSR_TEST_DIGEST_ONLY_RPM";
    let dir = tempfile::tempdir()?;
    if std::env::var_os(CHILD).is_none() {
        // The verifier looks up rpm on PATH. Isolate the test double from other tests.
        let rpm = dir.path().join("rpm");
        fs::write(
            &rpm,
            "#!/bin/sh\nprintf '    Header SHA256 digest: OK\\n    Payload SHA256 digest: OK\\n'\n",
        )?;
        fs::set_permissions(rpm, fs::Permissions::from_mode(0o700))?;
        let output = Command::new(std::env::current_exe()?)
            .env("PATH", dir.path())
            .env(CHILD, "1")
            .args([
                "--exact",
                "digest_only_rpm_check_cannot_supply_a_verified_dependency",
            ])
            .kill_on_drop(true)
            .output()
            .await?;
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }

    let server = ScriptedServer::start([ScriptedStep::new(
        "GET",
        "/build/Base/standard/x86_64/_repository/compat-alt-b",
        200,
        RPM,
    )])
    .await;
    let (client, url) = client(&server, dir.path())?;
    let remote = Remote::new(&client, &url)?;
    let error = BuildDependencies::parse(BUILDINFO)?
        .prepare(
            DependencyOptions {
                remote: Some(&remote),
                api_url: url.as_str(),
                cache_dir: dir.path(),
                build_arch: "x86_64",
                verify_signatures: true,
            },
            Kind::Rpm,
        )
        .await
        .expect_err("a digest-only check must not satisfy signature verification");
    assert!(error.to_string().contains("local RPM keyring"), "{error}");
    server
        .verify()
        .expect("one download from the selected repository");
    Ok(())
}

#[test]
fn buildinfo_rejects_an_embedded_resolution_error() {
    let error =
        BuildDependencies::parse(b"<buildinfo><error>nothing provides Missing</error></buildinfo>")
            .expect_err("embedded buildinfo errors must not be treated as resolved dependencies");
    assert!(
        error.to_string().contains("nothing provides Missing"),
        "{error}"
    );
}

// A minimal native Debian binary with an all-architecture control file,
// repacked from the existing widget fixture with its original data member.
fn deb_all() -> Vec<u8> {
    include_str!("fixtures/multiformat/widget-common_1_all.deb.hex")
        .lines()
        .flat_map(|line| line.as_bytes().as_chunks::<2>().0)
        .map(|pair| {
            u8::from_str_radix(str::from_utf8(pair).expect("ASCII hex"), 16)
                .expect("Debian fixture is hex")
        })
        .collect()
}

fn cpio(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    for (name, contents) in members
        .iter()
        .copied()
        .chain(std::iter::once(("TRAILER!!!", &[][..])))
    {
        let size = contents.len();
        let namesize = name.len() + 1;
        write!(
            archive,
            "07070100000000000081a400000000000000000000000100000000{size:08x}00000000000000000000000000000000{namesize:08x}00000000{name}\0",
        )
        .expect("memory buffer");
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(contents);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive
}

const DEB: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture.deb");
const DEB_INFO: &[u8] = include_bytes!("fixtures/multiformat/debian-buildinfo.xml");

#[tokio::test]
async fn debian_resolves_epoch_all_and_cross_repository_inputs_and_validates_offline() -> Result<()>
{
    let all = deb_all();
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-deb&binary=widget-common",
            200,
            cpio(&[("widget-common.deb", &all), ("obsr-fixture-deb.deb", DEB)]),
        ),
        ScriptedStep::new(
            "GET",
            "/build/Alt/R/aarch64/_repository?view=cpio&binary=widget-common",
            200,
            cpio(&[("widget-common.deb", &all)]),
        ),
        ScriptedStep::new(
            "GET",
            "/build/Alt/R/x86_64/_repository?view=cpio&binary=widget-common",
            200,
            cpio(&[("widget-common.deb", &all)]),
        ),
    ]).await;
    let dir = tempfile::tempdir()?;
    let (client, url) = client(&server, dir.path())?;
    let remote = Remote::new(&client, &url)?;
    let deps = BuildDependencies::parse(DEB_INFO)?;
    let options = |remote| DependencyOptions {
        remote,
        api_url: url.as_str(),
        cache_dir: dir.path(),
        build_arch: "x86_64",
        verify_signatures: false,
    };
    let online = deps.prepare(options(Some(&remote)), Kind::Debian).await?;
    let packages = online.packages();
    assert_eq!(packages.len(), 4);
    assert_eq!(
        packages[0].path.file_name().and_then(|name| name.to_str()),
        Some("obsr-fixture-deb_2.0~rc1-3_amd64.deb"),
    );
    assert_eq!(fs::read(&packages[0].path)?, DEB);
    for package in &packages[1..] {
        assert_eq!(
            package.path.file_name().and_then(|name| name.to_str()),
            Some("widget-common_1_all.deb")
        );
        assert_eq!(fs::read(&package.path)?, all);
    }
    assert_ne!(
        packages[1].path, packages[2].path,
        "different source projects"
    );
    assert_ne!(
        packages[2].path, packages[3].path,
        "different repository architectures"
    );
    assert_eq!(packages[3].selection.sysroot, Some(true));
    let offline = deps.prepare(options(None), Kind::Debian).await?;
    assert!(
        offline
            .packages()
            .iter()
            .map(|p| &p.path)
            .eq(packages.iter().map(|p| &p.path))
    );

    // Change data.tar.gz while leaving the compressed control header unchanged.
    let mut damaged = DEB.to_vec();
    let last = damaged.len() - 4;
    damaged[last] ^= 1;
    fs::write(&packages[0].path, damaged)?;
    let error = deps
        .prepare(options(None), Kind::Debian)
        .await
        .expect_err("corrupt package must fail offline");
    let error = error.to_string();
    assert!(
        error.contains("obsr-fixture-deb") && error.contains("SHA-256"),
        "{error}"
    );
    server
        .verify()
        .expect("one download for each repository and architecture");
    Ok(())
}

#[tokio::test]
async fn arch_dependencies_preserve_compression_suffixes_and_cached_selection() -> Result<()> {
    const INFO: &[u8] = include_bytes!("fixtures/multiformat/arch-buildinfo.xml");
    const ANY: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture-split.pkg.tar.zst");
    const XZ: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture-2.pkg.tar.xz");
    const GZ: &[u8] = include_bytes!("../../obsr-repostore/tests/data/fixture-1.pkg.tar.gz");
    const EXACT: &str = "obsr-fixture-arch-1.9-1-x86_64.pkg.tar.gz";
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "GET",
            "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-split&binary=obsr-fixture-arch",
            200,
            cpio(&[("obsr-fixture-arch.pkg.tar.xz", XZ), ("obsr-fixture-split.pkg.tar.zst", ANY)]),
        ),
        ScriptedStep::new(
            "GET",
            &format!("/build/Other/R/x86_64/arch-header-base?view=cpio&binary={EXACT}"),
            200,
            cpio(&[(EXACT, GZ)]),
        ),
        ScriptedStep::new(
            "GET",
            "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-split",
            404,
            "no longer present",
        ),
    ]).await;
    let dir = tempfile::tempdir()?;
    let (client, url) = client(&server, dir.path())?;
    let remote = Remote::new(&client, &url)?;
    let options = |remote| DependencyOptions {
        remote,
        api_url: url.as_str(),
        cache_dir: dir.path(),
        build_arch: "x86_64",
        verify_signatures: false,
    };
    let deps = BuildDependencies::parse(INFO)?;
    let online = deps.prepare(options(Some(&remote)), Kind::Arch).await?;
    let expected = [
        ("obsr-fixture-split-1.10-2-any.pkg.tar.zst", ANY),
        ("obsr-fixture-arch-1.10-2-x86_64.pkg.tar.xz", XZ),
        (EXACT, GZ),
    ];
    assert_eq!(online.packages().len(), expected.len());
    for (package, (filename, bytes)) in online.packages().iter().zip(expected) {
        assert_eq!(
            package.path.file_name().and_then(|name| name.to_str()),
            Some(filename)
        );
        assert_eq!(fs::read(&package.path)?, bytes);
    }

    let next_info = str::from_utf8(INFO)?.replacen(r#"version="1.10""#, r#"version="1.11""#, 1);
    let next = BuildDependencies::parse(next_info.as_bytes())?;
    let error = next
        .prepare(options(Some(&remote)), Kind::Arch)
        .await
        .expect_err("updated dependency is missing");
    assert!(error.to_string().contains("404"), "{error}");
    let cached = deps.prepare(options(None), Kind::Arch).await?;
    assert!(
        cached
            .packages()
            .iter()
            .map(|p| &p.path)
            .eq(online.packages().iter().map(|p| &p.path))
    );
    server
        .verify()
        .expect("offline must reuse the earlier exact selection");
    Ok(())
}

#[tokio::test]
async fn rejected_dependency_archives_do_not_seed_the_offline_cache() -> Result<()> {
    const INFO: &[u8] = br#"<buildinfo><arch>x86_64</arch><bdep name="obsr-fixture-deb" epoch="1" version="2.0~rc1" release="3" arch="amd64" project="Deps" repository="R" hdrmd5="9f7c69aeb22f5a1affa8b7a91c890549"/></buildinfo>"#;
    const SOURCE: &str = "/build/Deps/R/x86_64/_repository?view=cpio&binary=obsr-fixture-deb";
    let archive = cpio(&[("obsr-fixture-deb.deb", DEB)]);
    let all = deb_all();
    let deps = BuildDependencies::parse(INFO)?;
    for (status, body) in [
        (403, b"forbidden".to_vec()),
        (404, b"not found".to_vec()),
        (200, archive[..archive.len() - 1].to_vec()),
        (
            200,
            cpio(&[
                ("obsr-fixture-deb.deb", DEB),
                (".errors", b"missing other binary\n"),
            ]),
        ),
        (200, cpio(&[])),
        (
            200,
            cpio(&[("obsr-fixture-deb.deb", DEB), ("obsr-fixture-deb.deb", DEB)]),
        ),
        (200, cpio(&[("other.deb", DEB)])),
        (200, cpio(&[("obsr-fixture-deb.deb", &all)])),
    ] {
        let server = ScriptedServer::start([ScriptedStep::new("GET", SOURCE, status, body)]).await;
        let dir = tempfile::tempdir()?;
        let (client, url) = client(&server, dir.path())?;
        let remote = Remote::new(&client, &url)?;
        let options = |remote| DependencyOptions {
            remote,
            api_url: url.as_str(),
            cache_dir: dir.path(),
            build_arch: "x86_64",
            verify_signatures: false,
        };
        let error = deps
            .prepare(options(Some(&remote)), Kind::Debian)
            .await
            .expect_err("invalid dependency response");
        let error = error.to_string();
        assert!(error.contains("Deps/R/x86_64/_repository"), "{error}");
        if status != 200 {
            assert!(error.contains(&status.to_string()), "{error}");
        }
        let error = deps
            .prepare(options(None), Kind::Debian)
            .await
            .expect_err("invalid response must not supply an offline dependency");
        let error = error.to_string();
        assert!(
            error.contains("--offline") && error.contains("obsr-fixture-deb"),
            "{error}"
        );
        server.verify().expect("do not retry from other sources");
    }
    Ok(())
}
