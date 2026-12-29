use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, RequestBuilder, StatusCode};
use roxmltree::Document;
use tokio::process::Command;

use super::{BASE, PROJECT};
use crate::cpio;
use crate::e2e::oracle::{
    Differential, EVIDENCE_TIMEOUT, Side, binary_list, digest, normalize_config, recipe_archive,
    response, save_evidence, scrub_evidence, submit_fixture, xml_body,
};
use crate::e2e::{Run, exec};

const TARGET: &str = "standard/x86_64";
const MISSING: &str = "obsr-oracle-missing";
const SOURCES: &[(&str, &[&str])] = &[
    ("obsr-lib", &["PKGBUILD", "obsr.c", "obsr.h"]),
    ("obsr-app", &["PKGBUILD", "main.c"]),
];
const EVIDENCE_LIMIT: usize = 512 * 1024;
const EVIDENCE: [(&str, &str); 4] = [
    ("/x86_64/obsr-lib/_log?nostream=1&last=1", "obsr-lib.log"),
    (
        "/x86_64/_jobhistory?package=obsr-lib&limit=10",
        "obsr-lib.jobhistory.xml",
    ),
    ("/_buildconfig", "buildconfig.txt"),
    ("/x86_64/obsr-lib/_buildinfo", "obsr-lib.buildinfo.xml"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum V1Status {
    Published,
    LibraryFailed,
    Pending,
}

fn v1_status(result: &str) -> Result<V1Status> {
    let document = Document::parse(result)?;
    let Some(target) = document.descendants().find(|node| {
        node.has_tag_name("result")
            && node.attribute("repository") == Some("standard")
            && node.attribute("arch") == Some("x86_64")
    }) else {
        return Ok(V1Status::Pending);
    };
    let has_status = |package, code| {
        target.children().any(|status| {
            status.has_tag_name("status")
                && status.attribute("package") == Some(package)
                && status.attribute("code") == Some(code)
        })
    };
    if has_status("obsr-lib", "failed") {
        Ok(V1Status::LibraryFailed)
    } else if target.attribute("code") == Some("published")
        && target.attribute("dirty") != Some("true")
        && SOURCES
            .iter()
            .all(|(name, _)| has_status(name, "succeeded"))
    {
        Ok(V1Status::Published)
    } else {
        Ok(V1Status::Pending)
    }
}

async fn evidence_body(request: RequestBuilder) -> Result<String> {
    let mut response = response(request.timeout(EVIDENCE_TIMEOUT), StatusCode::OK).await?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        let remaining = EVIDENCE_LIMIT - body.len();
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            // Exclude the partial line so redaction never sees a split credential.
            body.truncate(
                body.iter()
                    .rposition(|byte| *byte == b'\n')
                    .map_or(0, |i| i + 1),
            );
            body.extend_from_slice(b"[truncated at 512 KiB]\n");
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()))
}

fn note_evidence_error(run: &Run, result: Result<()>) {
    if let Err(error) = result {
        tracing::warn!("{}", scrub_evidence(run, &format!("{error:#}")));
    }
}

async fn collect_evidence(
    run: &Run,
    reports: &Path,
    get: &impl Fn(&str) -> RequestBuilder,
    collected: &mut [bool; EVIDENCE.len()],
) {
    if let Err(error) = fs::create_dir_all(reports) {
        note_evidence_error(
            run,
            Err(error).context("creating upstream evidence directory"),
        );
        return;
    }
    for ((endpoint, name), complete) in EVIDENCE.into_iter().zip(collected) {
        if *complete {
            continue;
        }
        let path = format!("/build/{PROJECT}/standard{endpoint}");
        let result = evidence_body(get(&path))
            .await
            .and_then(|text| save_evidence(run, &reports.join(name), &text));
        *complete = result.is_ok();
        if let Err(error) = result {
            note_evidence_error(
                run,
                save_evidence(
                    run,
                    &reports.join(format!("{name}.unavailable.txt")),
                    &format!("{error:#}\n"),
                ),
            );
        }
    }
}

async fn wait_for_v1(
    run: &Run,
    reports: &Path,
    get: impl Fn(&str) -> RequestBuilder,
) -> Result<()> {
    let path = format!("/build/{PROJECT}/_result?repository=standard&arch=x86_64");
    let deadline = Instant::now() + run.build_timeout;
    let mut first_failure = false;
    let mut collected = [false; EVIDENCE.len()];
    loop {
        let result = response(get(&path).timeout(EVIDENCE_TIMEOUT), StatusCode::OK)
            .await?
            .text()
            .await?;
        let status = v1_status(&result)?;
        if status == V1Status::LibraryFailed && !first_failure {
            first_failure = true;
            let first = reports.join("v1-first-failure");
            collect_evidence(run, &first, &get, &mut collected).await;
            note_evidence_error(run, save_evidence(run, &first.join("result.xml"), &result));
        }
        let final_result = reports.join("v1-result.upstream.xml");
        if status == V1Status::Published {
            return save_evidence(run, &final_result, &result);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            note_evidence_error(run, save_evidence(run, &final_result, &result));
            if collected.contains(&false) {
                collect_evidence(run, &reports.join("v1-timeout"), &get, &mut collected).await;
            }
            anyhow::bail!(
                "pinned upstream did not publish v1: {}",
                scrub_evidence(run, &result)
            );
        }
        tokio::time::sleep(run.poll.min(remaining)).await;
    }
}

async fn build_sources(run: &mut Run, fixtures: &Path, reports: &Path) -> Result<()> {
    for &(name, files) in SOURCES {
        let fixture = fixtures.join(name);
        submit_fixture(
            run,
            PROJECT,
            name,
            files.iter().map(|file| fixture.join(file)),
            reports,
        )
        .await?;
    }

    wait_for_v1(run, reports, |path| {
        Side::Upstream.request(run, Method::GET, path)
    })
    .await
}

fn buildinfo(body: &[u8], headers: &BTreeMap<&str, String>, stored_recipe: bool) -> Result<String> {
    let text = std::str::from_utf8(body)?;
    let document = Document::parse(text)?;
    let root = document.root_element();
    ensure!(root.has_tag_name("buildinfo"), "not a buildinfo document");
    ensure!(
        root.children().all(|node| !node.has_tag_name("error")),
        "unexpected build dependency error"
    );
    if stored_recipe {
        ensure!(
            root.children()
                .any(|node| node.has_tag_name("file") && node.text() == Some("PKGBUILD")),
            "the stored recipe selection is not PKGBUILD"
        );
    }
    let mut dependencies = HashSet::new();
    let mut replacements = Vec::new();
    let mut preinstalled_curl = false;
    let mut preinstalled_ca_certificates = false;
    for dep in root.children().filter(|node| node.has_tag_name("bdep")) {
        let name = dep.attribute("name").context("unnamed build dependency")?;
        dependencies.insert(name);
        if dep.attribute("preinstall") == Some("1") {
            match name {
                "curl" => preinstalled_curl = true,
                "ca-certificates" => preinstalled_ca_certificates = true,
                _ => {}
            }
        }
        if let Some(expected) = headers.get(name) {
            let checksum = dep
                .attribute_node("hdrmd5")
                .with_context(|| format!("missing .PKGINFO checksum for {name}"))?;
            ensure!(
                checksum.value() == expected.as_str(),
                "wrong .PKGINFO checksum for {name}"
            );
            replacements.push(checksum.range_value());
        }
    }
    ensure!(
        dependencies.contains("obsr-lib")
            && dependencies.contains("obsr-data")
            && !dependencies.contains("obsr-wrong-arch"),
        "buildinfo did not select the x86_64 dependencies"
    );
    ensure!(preinstalled_curl, "buildinfo did not preinstall curl");
    ensure!(
        preinstalled_ca_certificates,
        "buildinfo did not preinstall ca-certificates"
    );
    // Only the two independently built inputs have volatile .PKGINFO
    // contents. Verify their references first; leave locked-base hashes and
    // all dependency ordering, versions, origins and flags in the comparison.
    let mut checked = text.to_owned();
    for range in replacements.into_iter().rev() {
        checked.replace_range(range, "verified-PKGINFO");
    }
    xml_body(checked.as_bytes())
}

fn missing_buildinfo(_: Side, body: &[u8]) -> Result<String> {
    let document = Document::parse(std::str::from_utf8(body)?)?;
    ensure!(
        document.root_element().has_tag_name("buildinfo")
            && document.descendants().any(|node| {
                node.has_tag_name("error") && node.text().is_some_and(|text| text.contains(MISSING))
            }),
        "buildinfo did not report the requested missing dependency"
    );
    xml_body(body)
}

fn archive(body: &[u8], first: &[u8], second: &[u8]) -> Result<String> {
    let mut members = Vec::new();
    cpio::for_each_member(body, |name, content| {
        let info = match members.len() {
            0 if content == first => digest(content),
            1 if content == second => digest(content),
            2 if name == ".errors" => {
                let error = std::str::from_utf8(content)?;
                ensure!(error.contains(MISSING), "cpio .errors omitted {MISSING}");
                error.to_owned()
            }
            _ => anyhow::bail!("unexpected newc member {name} at {}", members.len()),
        };
        members.push(format!("{name}\t{info}"));
        Ok(())
    })?;
    ensure!(
        members.len() == 3,
        "newc did not return two packages and .errors"
    );
    Ok(members.join("\n"))
}

fn build_config(_: Side, body: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(body)?;
    ensure!(
        text.lines().any(|line| line == "Type: arch"),
        "not an Arch build config"
    );
    normalize_config(text)
}

async fn built_headers(
    run: &Run,
    side: Side,
    repository: &str,
    dir: &Path,
) -> Result<BTreeMap<&'static str, String>> {
    let package = dir.join(format!("{}.pkg.tar", side.label()));
    let mut headers = BTreeMap::new();
    for name in ["obsr-lib", "obsr-data"] {
        let response = response(
            side.request(run, Method::GET, &format!("{repository}/{name}")),
            StatusCode::OK,
        )
        .await?;
        fs::write(&package, response.bytes().await?)?;
        let output = exec::capture(
            Command::new("bsdtar")
                .arg("-xOf")
                .arg(&package)
                .arg(".PKGINFO"),
            &run.private,
        )
        .await?;
        ensure!(
            output.status.success(),
            "{}: cannot inspect {name} .PKGINFO: {}",
            side.label(),
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(
            std::str::from_utf8(&output.stdout)?
                .lines()
                .any(|line| line.strip_prefix("pkgname = ") == Some(name)),
            "{}: by-name binary is not {name}",
            side.label()
        );
        headers.insert(name, digest(&output.stdout));
    }
    Ok(headers)
}

async fn indexes(run: &Run, side: Side, work: &Path) -> Result<String> {
    let name = PROJECT.replace(':', "_");
    let work = work.join(format!("{}-index", side.label()));
    fs::create_dir(&work)?;
    let upstream = format!("/published/{PROJECT}/{TARGET}");
    let url = match side {
        Side::Upstream => None,
        Side::Obsr => Some(run.arch_url().await?),
    };
    let fetch = |file: &str| match &url {
        None => side.request(run, Method::GET, &format!("{upstream}/{file}")),
        Some(url) => run.client.get(format!("{url}/{file}")),
    };
    for stem in ["db", "files"] {
        for suffix in ["", ".sig", ".tar.gz", ".tar.gz.sig"] {
            let file = format!("{name}.{stem}{suffix}");
            let response = response(fetch(&file), StatusCode::OK).await?;
            fs::write(work.join(&file), response.bytes().await?)?;
        }
    }
    let script = run.root.join("e2e/fixtures/arch/oracle/index.py");
    let list = run
        .exec(
            Command::new("python3")
                .arg(&script)
                .args(["list", &name])
                .arg(&work),
        )
        .await?;
    for package in list.lines() {
        ensure!(
            package
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._+-:".contains(&byte))
                && package.contains(".pkg.tar."),
            "unsafe Arch package filename {package:?}"
        );
        for file in [package.to_owned(), format!("{package}.sig")] {
            let response = response(fetch(&file), StatusCode::OK).await?;
            fs::write(work.join(&file), response.bytes().await?)?;
        }
    }
    run.exec(
        Command::new("python3")
            .arg(script)
            .args(["compare", &name])
            .arg(work),
    )
    .await
}

impl Run {
    /// Compare v1 with independent OBS builds on the pinned HTTP reference.
    pub(in crate::e2e) async fn arch_oracle(&mut self, seed: &[PathBuf]) -> Result<()> {
        ensure!(!seed.is_empty(), "Arch oracle needs verified base packages");
        let fixtures = self.root.join("e2e/fixtures/arch");
        let work = self.private.join("arch-oracle");
        let reports = self.artifacts.join("arch-oracle");
        build_sources(self, &fixtures, &reports).await?;
        // Building on the oracle can outlast the OBSR token lifetime.
        self.refresh().await?;
        let mut diff = Differential::new(self, reports);
        let recipe = fs::read(fixtures.join("obsr-app/PKGBUILD"))?;
        fs::write(work.join("PKGBUILD"), &recipe)?;
        let build = format!("/build/{PROJECT}/{TARGET}");
        let base = format!("/build/{BASE}/{TARGET}/_repository");
        let info = format!("{build}/obsr-app/_buildinfo");
        let submitted = format!("{build}/_repository/_buildinfo");
        let ok = StatusCode::OK;

        diff.targets(PROJECT, "obsr-app", "standard", "x86_64")
            .await?;
        diff.probe(
            "buildconfig",
            Method::GET,
            &format!("/build/{PROJECT}/standard/_buildconfig"),
            ok,
            None,
            build_config,
        )
        .await?;
        let repo = format!("{build}/_repository");
        let upstream_headers = built_headers(diff.run, Side::Upstream, &repo, &work).await;
        let obsr_headers = built_headers(diff.run, Side::Obsr, &repo, &work).await;
        let normalize_buildinfo = |side, body: &[u8], stored_recipe| {
            let headers = match side {
                Side::Upstream => &upstream_headers,
                Side::Obsr => &obsr_headers,
            };
            buildinfo(
                body,
                headers.as_ref().map_err(|err| anyhow::anyhow!("{err:#}"))?,
                stored_recipe,
            )
        };
        diff.probe_xml("buildinfo-get", &info, None, |side, body| {
            normalize_buildinfo(side, body, true)
        })
        .await?;
        diff.probe_xml(
            "buildinfo-post-raw",
            &submitted,
            Some(("text/plain", &recipe)),
            |side, body| normalize_buildinfo(side, body, false),
        )
        .await?;
        let newc = recipe_archive(diff.run, &work, "PKGBUILD").await?;
        // Replay osc 1.28's local-recipe wire shape without running the CLI.
        diff.probe_xml(
            "buildinfo-post-newc",
            &format!("{submitted}?debug=0"),
            Some(("application/xml; charset=utf-8", &newc)),
            |side, body| normalize_buildinfo(side, body, false),
        )
        .await?;
        diff.probe(
            "buildinfo-missing",
            Method::POST,
            &submitted,
            ok,
            Some(&fs::read(fixtures.join("oracle/PKGBUILD.missing"))?),
            missing_buildinfo,
        )
        .await?;
        diff.probe("repository-list", Method::GET, &base, ok, None, binary_list)
            .await?;
        let package = |name: &str| {
            let prefix = format!("{name}-");
            seed.iter()
                .find(|path| {
                    path.file_name()
                        .and_then(|value| value.to_str())
                        .and_then(|value| value.strip_prefix(&prefix))
                        .and_then(|version| version.as_bytes().first())
                        .is_some_and(u8::is_ascii_digit)
                })
                .with_context(|| format!("missing locked oracle input {name}"))
        };
        let first = package("filesystem")?;
        let second = package("zlib")?;
        let first_bytes = fs::read(first)?;
        let second_bytes = fs::read(second)?;
        for (label, binary) in [
            ("repository-by-name", "filesystem"),
            (
                "repository-by-filename",
                first
                    .file_name()
                    .and_then(|name| name.to_str())
                    .context("invalid filename")?,
            ),
        ] {
            diff.probe(
                label,
                Method::GET,
                &format!("{base}/{binary}"),
                ok,
                None,
                |_, body| {
                    ensure!(
                        body == first_bytes.as_slice(),
                        "binary differs from locked input"
                    );
                    Ok(digest(body))
                },
            )
            .await?;
        }
        diff.probe(
            "repository-error",
            Method::GET,
            &format!("{base}/{MISSING}"),
            StatusCode::NOT_FOUND,
            None,
            |_, body| xml_body(body),
        )
        .await?;
        diff.probe(
            "repository-cpio",
            Method::GET,
            &format!("{base}?view=cpio&binary=filesystem&binary=zlib&binary={MISSING}"),
            ok,
            None,
            |_, body| archive(body, &first_bytes, &second_bytes),
        )
        .await?;
        diff.run.refresh().await?;
        let upstream_index = indexes(diff.run, Side::Upstream, &work).await;
        let obsr_index = indexes(diff.run, Side::Obsr, &work).await;
        diff.compare_results("indexes", upstream_index, obsr_index)?;
        diff.finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::{Router, http::Uri};
    use tokio::net::TcpListener;

    use super::*;
    use crate::e2e::oracle::tests::replay_run;

    fn result_xml(library: &str, app: &str) -> String {
        format!(
            r#"<resultlist><result repository="standard" arch="x86_64" code="published">
              <status package="obsr-lib" code="{library}"/>
              <status package="obsr-app" code="{app}"/>
            </result></resultlist>"#,
        )
    }

    #[tokio::test]
    async fn v1_waits_for_both_packages_when_app_is_temporarily_unresolvable() -> Result<()> {
        let polls = Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback(move |uri: Uri| {
            let poll = polls.fetch_add(1, Ordering::Relaxed);
            async move {
                assert!(uri.path().ends_with("/_result"));
                if poll == 0 {
                    result_xml("succeeded", "unresolvable")
                } else {
                    result_xml("succeeded", "succeeded")
                }
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = tempfile::tempdir()?;
        let run = replay_run(dir.path(), Duration::from_secs(2))?;
        let result = wait_for_v1(&run, dir.path(), |path| {
            run.client.get(format!("http://{addr}{path}"))
        })
        .await;
        server.abort();
        result?;
        let published = fs::read_to_string(dir.path().join("v1-result.upstream.xml"))?;
        assert_eq!(published, result_xml("succeeded", "succeeded"));
        assert!(!dir.path().join("v1-first-failure").exists());
        Ok(())
    }

    #[tokio::test]
    async fn timed_out_failed_library_keeps_scrubbed_first_snapshot_and_retries_missing_reads()
    -> Result<()> {
        let config_reads = Arc::new(AtomicUsize::new(0));
        let app = Router::new().fallback(move |uri: Uri| {
            let config_read = uri.path().ends_with("/_buildconfig").then(|| config_reads.fetch_add(1, Ordering::Relaxed));
            async move {
                let ok = StatusCode::OK;
                let path = uri.path();
                if path.ends_with("/_result") {
                    (ok, result_xml("failed", "unresolvable"))
                } else if path.ends_with("/_log") {
                    (ok, format!("install failed\nAuthorization: Basic encoded-credential\nvalue: opensuse obsr-evidence-token obsr-evidence-secret\n{}", "x".repeat(EVIDENCE_LIMIT)))
                } else if config_read == Some(0) {
                    (StatusCode::NOT_FOUND, "private response must not be saved".to_owned())
                } else {
                    (ok, format!("content for {path}"))
                }
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = tempfile::tempdir()?;
        let run = replay_run(dir.path(), Duration::ZERO)?;
        let result = wait_for_v1(&run, dir.path(), |path| {
            run.client.get(format!("http://{addr}{path}"))
        })
        .await;
        server.abort();
        let error = result.expect_err("published repository must not hide a failed library");
        assert!(error.to_string().contains("did not publish v1"));
        let first = dir.path().join("v1-first-failure");
        assert_eq!(
            fs::read_to_string(first.join("result.xml"))?,
            result_xml("failed", "unresolvable")
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("v1-result.upstream.xml"))?,
            result_xml("failed", "unresolvable")
        );
        let log = fs::read_to_string(first.join("obsr-lib.log"))?;
        assert!(log.starts_with("install failed\n"));
        assert!(log.ends_with("[truncated at 512 KiB]\n"));
        for secret in ["opensuse", &run.token, &run.secret, "encoded-credential"] {
            assert!(!log.contains(secret));
        }
        let unavailable = fs::read_to_string(first.join("buildconfig.txt.unavailable.txt"))?;
        assert!(unavailable.contains("404"));
        assert!(!unavailable.contains("private response"));
        assert!(first.join("obsr-lib.buildinfo.xml").exists());
        assert!(first.join("obsr-lib.jobhistory.xml").exists());
        let final_evidence = dir.path().join("v1-timeout");
        assert!(
            fs::read_to_string(final_evidence.join("buildconfig.txt"))?.ends_with("/_buildconfig")
        );
        assert!(!final_evidence.join("obsr-lib.log").exists());
        Ok(())
    }

    #[test]
    fn buildinfo_only_normalizes_verified_local_checksums() -> anyhow::Result<()> {
        let body = br#"<buildinfo><file>PKGBUILD</file>
            <bdep name="obsr-lib" hdrmd5="first" preinstall="1"/>
            <bdep name="obsr-data" hdrmd5="shared"/>
            <bdep name="filesystem" hdrmd5="shared"/>
            <bdep name="curl" preinstall="1"/>
            <bdep name="ca-certificates" preinstall="1"/>
        </buildinfo>"#;
        let upstream =
            BTreeMap::from([("obsr-lib", "first".into()), ("obsr-data", "shared".into())]);
        let candidate = BTreeMap::from([
            ("obsr-lib", "second".into()),
            ("obsr-data", "shared".into()),
        ]);
        let normalized = buildinfo(body, &upstream, true)?;
        let view = Document::parse(&normalized)?;
        let filesystem = view
            .descendants()
            .find(|node| node.attribute("name") == Some("filesystem"));
        assert_eq!(
            filesystem.and_then(|node| node.attribute("hdrmd5")),
            Some("shared")
        );
        assert!(buildinfo(body, &candidate, true).is_err());

        let different = std::str::from_utf8(body)?.replace("first", "second");
        assert_eq!(
            buildinfo(different.as_bytes(), &candidate, true)?,
            normalized
        );

        let different = different.replace(
            "hdrmd5=\"second\" preinstall",
            "hdrmd5=\"second\" vminstall",
        );
        assert_ne!(
            buildinfo(different.as_bytes(), &candidate, true)?,
            normalized
        );
        Ok(())
    }

    #[test]
    fn buildinfo_requires_preinstalled_curl_and_ca_certificates() -> anyhow::Result<()> {
        let curl = r#"<bdep name="curl" preinstall="1"/>"#;
        let certificates = r#"<bdep name="ca-certificates" preinstall="1"/>"#;
        let response = |curl, certificates| {
            format!(
                r#"<buildinfo>
                    <bdep name="obsr-lib"/>
                    <bdep name="obsr-data"/>
                    <bdep name="ca-certificates-utils" preinstall="1"/>
                    {curl}
                    {certificates}
                </buildinfo>"#
            )
        };
        let headers = BTreeMap::new();
        buildinfo(response(curl, certificates).as_bytes(), &headers, false)?;

        for (curl, certificates, missing) in [
            (curl, "", "ca-certificates"),
            (curl, r#"<bdep name="ca-certificates"/>"#, "ca-certificates"),
            ("", certificates, "curl"),
            (r#"<bdep name="curl"/>"#, certificates, "curl"),
        ] {
            let body = response(curl, certificates);
            let error = buildinfo(body.as_bytes(), &headers, false)
                .expect_err("buildinfo must reject an incomplete preinstall closure");
            assert_eq!(
                error.to_string(),
                format!("buildinfo did not preinstall {missing}")
            );
        }
        Ok(())
    }
}
