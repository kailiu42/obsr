use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use reqwest::{Method, StatusCode, header};
use roxmltree::Document;
use tokio::process::Command;

use super::{ARCH, BASE, INDEX, PROJECT, REPO};
use crate::e2e::arch::oracle::{
    Differential, Side, checkout_fixture, normalize_config, prepare, provision_projects, response,
    upstream_osc, upstream_text, xml_body,
};
use crate::e2e::{Run, exec};
use crate::{checksum, cpio};

const VERSION: &str = "1.0-r1";
const MISSING: &str = "obsr-oracle-missing";
const FIXTURES: &[(&str, &[&str], &[&str])] = &[
    (
        "obsr-lib",
        &["APKBUILD", "obsr.c", "obsr.h"],
        &["obsr-data", "obsr-lib"],
    ),
    ("obsr-app", &["APKBUILD", "main.c"], &["obsr-app"]),
];

fn evidence(run: &Run, path: &Path, text: &str) -> Result<()> {
    fs::write(path, run.scrub(text).replace("opensuse", "[REDACTED]"))?;
    Ok(())
}

async fn submit(run: &Run, fixtures: &Path, work: &Path) -> Result<()> {
    for &(package, files, _) in FIXTURES {
        let checkout = checkout_fixture(run, PROJECT, package, work).await?;
        for file in files {
            fs::copy(fixtures.join(package).join(file), checkout.join(file))?;
        }
        let mut add = vec!["add"];
        add.extend_from_slice(files);
        upstream_osc(run, work, &add, &checkout).await?;
        upstream_osc(
            run,
            work,
            &["commit", "-m", "Add Alpine lifecycle fixture"],
            &checkout,
        )
        .await?;
    }
    Ok(())
}

async fn published(run: &Run, build: &str, reports: &Path) -> Result<()> {
    let path = format!("/build/{PROJECT}/_result?repository={REPO}&arch={ARCH}");
    let deadline = Instant::now() + run.build_timeout;
    loop {
        let result = response(
            Side::Upstream
                .request(run, Method::GET, &path)
                .timeout(Duration::from_secs(15)),
            StatusCode::OK,
        )
        .await?
        .text()
        .await?;
        let document = Document::parse(&result)?;
        let published = document.root_element().children().any(|target| {
            target.has_tag_name("result")
                && target.attribute("repository") == Some(REPO)
                && target.attribute("arch") == Some(ARCH)
                && target.attribute("code") == Some("published")
                && target.attribute("dirty") != Some("true")
                && FIXTURES.iter().all(|(package, _, _)| {
                    target.children().any(|node| {
                        node.has_tag_name("status")
                            && node.attribute("package") == Some(*package)
                            && node.attribute("code") == Some("succeeded")
                    })
                })
        });
        let remaining = deadline.saturating_duration_since(Instant::now());
        if published || remaining.is_zero() {
            evidence(run, &reports.join("result.upstream.xml"), &result)?;
            if published {
                return Ok(());
            }
            for &(package, _, _) in FIXTURES {
                for (endpoint, extension) in [
                    ("_log?nostream=1&last=1", "log"),
                    ("_buildinfo", "buildinfo.xml"),
                ] {
                    let url = format!("{build}/{package}/{endpoint}");
                    let output = Side::Upstream
                        .request(run, Method::GET, &url)
                        .timeout(Duration::from_secs(10))
                        .send()
                        .await;
                    let text = match output {
                        Ok(response) => {
                            let status = response.status();
                            match response.text().await {
                                Ok(text) => format!("HTTP {status}\n{text}"),
                                Err(err) => format!("HTTP {status}\n{err}"),
                            }
                        }
                        Err(err) => err.to_string(),
                    };
                    evidence(
                        run,
                        &reports.join(format!("{package}.upstream.{extension}")),
                        &text,
                    )?;
                }
            }
            bail!("pinned upstream did not publish the Alpine builds (see result.upstream.xml)");
        }
        tokio::time::sleep(run.poll.min(remaining)).await;
    }
}

async fn compare_text(
    diff: &mut Differential<'_>,
    reports: &Path,
    name: &str,
    mut fetch: impl AsyncFnMut(&Run, Side) -> Result<String>,
    normalize: impl Fn(Side, &str) -> Result<String>,
) -> Result<()> {
    diff.run.refresh().await?;
    let mut results = Vec::with_capacity(2);
    for side in [Side::Upstream, Side::Obsr] {
        let fetched = fetch(diff.run, side).await;
        let path = reports.join(format!("{name}.{}.raw.txt", side.label()));
        match &fetched {
            Ok(text) => evidence(diff.run, &path, text)?,
            Err(error) => evidence(diff.run, &path, &format!("{error:#}"))?,
        }
        results.push(fetched.and_then(|text| normalize(side, &text)));
    }
    let obsr = results.pop().context("missing OBSR response")?;
    let upstream = results.pop().context("missing upstream response")?;
    diff.compare_results(name, upstream, obsr)
}

async fn text(run: &Run, side: Side, path: &str, upload: Option<&[u8]>) -> Result<String> {
    let method = if upload.is_some() {
        Method::POST
    } else {
        Method::GET
    };
    let mut request = side
        .request(run, method, path)
        .header(header::ACCEPT, "application/xml");
    if let Some(bytes) = upload {
        request = request
            .header(header::CONTENT_TYPE, "text/plain")
            .body(bytes.to_vec());
    }
    let response = request.timeout(Duration::from_secs(30)).send().await?;
    let status = response.status();
    let error = response
        .headers()
        .get("x-opensuse-errorcode")
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()?;
    let body = response.text().await?;
    ensure!(
        status == StatusCode::OK && error.is_none(),
        "HTTP {status}; errorcode={error:?}\n{body}"
    );
    Ok(body)
}

type Headers = BTreeMap<&'static str, String>;

fn buildinfo(
    text: &str,
    stored: bool,
    package: &str,
    binaries: &[&str],
    headers: &Headers,
) -> Result<String> {
    let doc = Document::parse(text)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("buildinfo")
            && root.attribute("project") == Some(PROJECT)
            && root.attribute("repository") == Some(REPO)
            && root
                .children()
                .any(|node| node.has_tag_name("arch") && node.text() == Some(ARCH))
            && !root.children().any(|node| node.has_tag_name("error")),
        "not a resolved Alpine buildinfo for {PROJECT}/{REPO}/{ARCH}"
    );
    if stored {
        for (element, expected) in [("file", "APKBUILD"), ("versrel", "1.0-1")] {
            ensure!(
                root.children()
                    .any(|node| node.has_tag_name(element) && node.text() == Some(expected)),
                "{package}: buildinfo did not report {element}={expected}"
            );
        }
    }
    let subpackages: Vec<_> = root
        .children()
        .filter(|node| node.has_tag_name("subpack"))
        .map(|node| node.text().context("empty buildinfo subpackage"))
        .collect::<Result<_>>()?;
    ensure!(
        subpackages.as_slice() == binaries,
        "{package}: wrong or out-of-order buildinfo subpackages {subpackages:?}"
    );
    let mut seen = BTreeSet::new();
    let mut replacements = Vec::new();
    for dep in root.children().filter(|node| node.has_tag_name("bdep")) {
        let name = dep.attribute("name").context("unnamed build dependency")?;
        let Some(expected) = headers.get(name) else {
            continue;
        };
        let hash = dep
            .attribute_node("hdrmd5")
            .context("missing APK control hash")?;
        ensure!(
            dep.attribute("version") == Some("1.0")
                && dep.attribute("release") == Some("r1")
                && dep.attribute("project") == Some(PROJECT)
                && dep.attribute("repository") == Some(REPO)
                && hash.value() == expected,
            "{name}: buildinfo did not bind the expected v1 package and its .PKGINFO"
        );
        ensure!(seen.insert(name), "{name}: duplicate fixture dependency");
        replacements.push(hash.range_value());
    }
    if package == "obsr-app" {
        ensure!(
            seen == BTreeSet::from(["obsr-data", "obsr-lib"]),
            "missing v1 fixture dependencies"
        );
    }
    // Independent builds differ in .PKGINFO bytes (e.g. builddate). Check the
    // hash against each output before comparing all other fields, including
    // dependency flags, order and hashes of inputs from the locked seed.
    let mut normalized = text.to_owned();
    for range in replacements.into_iter().rev() {
        normalized.replace_range(range, "verified-PKGINFO");
    }
    xml_body(normalized.as_bytes())
}

fn missing(text: &str) -> Result<String> {
    let document = Document::parse(text)?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("buildinfo")
            && root.children().any(|node| {
                node.has_tag_name("error")
                    && node.text().is_some_and(|error| error.contains(MISSING))
            }),
        "Alpine buildinfo did not report the missing fixture dependency"
    );
    xml_body(text.as_bytes())
}

fn filename(name: &str) -> String {
    format!("{name}-{VERSION}.apk")
}

type Packages = BTreeMap<String, Vec<u8>>;

fn package_inventory(text: &str, expected: &Packages) -> Result<String> {
    let doc = Document::parse(text)?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("binarylist"), "not a build binary list");
    let mut files = BTreeSet::new();
    for entry in root.children().filter(|node| node.is_element()) {
        ensure!(
            entry.has_tag_name("binary"),
            "unexpected listing element {entry:?}"
        );
        let name = entry
            .attribute("filename")
            .context("missing build filename")?;
        if name.ends_with(".apk") {
            let bytes = expected
                .get(name)
                .with_context(|| format!("unexpected APK {name}"))?;
            ensure!(
                entry
                    .attribute("size")
                    .context("missing APK size")?
                    .parse::<usize>()?
                    == bytes.len()
                    && files.insert(name),
                "wrong size or duplicate APK {name}"
            );
        }
    }
    ensure!(
        files
            .iter()
            .copied()
            .eq(expected.keys().map(String::as_str)),
        "missing APK output"
    );
    Ok(files.into_iter().collect::<Vec<_>>().join("\n"))
}

async fn package_bytes(
    run: &Run,
    side: Side,
    build: &str,
    directory: &Path,
) -> Result<[Packages; 2]> {
    let mut packages = [Packages::new(), Packages::new()];
    for (group, &(source, _, names)) in packages.iter_mut().zip(FIXTURES) {
        for name in names {
            let file = filename(name);
            let data = response(
                side.request(run, Method::GET, &format!("{build}/{source}/{file}")),
                StatusCode::OK,
            )
            .await?
            .bytes()
            .await?;
            let published = match side {
                Side::Upstream => {
                    let body = response(
                        side.request(run, Method::GET, &publication_path(&file)),
                        StatusCode::OK,
                    )
                    .await?
                    .bytes()
                    .await?;
                    fs::write(directory.join(&file), &body)?;
                    body == data
                }
                Side::Obsr => fs::read(directory.join(&file))? == data.as_ref(),
            };
            ensure!(
                published,
                "{} {file}: published bytes differ from direct build download",
                side.label()
            );
            group.insert(file, data.to_vec());
        }
    }
    Ok(packages)
}

async fn headers(run: &Run, directory: &Path) -> Result<Headers> {
    let mut hashes = Headers::new();
    for name in ["obsr-lib", "obsr-data"] {
        let output = exec::capture(
            Command::new("bsdtar")
                .arg("-xOf")
                .arg(directory.join(filename(name)))
                .arg(".PKGINFO"),
            &run.private,
        )
        .await?;
        ensure!(
            output.status.success() && !output.stdout.is_empty(),
            "missing {name} .PKGINFO"
        );
        hashes.insert(name, checksum::lowercase_hex(&Md5::digest(output.stdout)));
    }
    Ok(hashes)
}

fn publication_path(file: &str) -> String {
    format!("/published/{PROJECT}/{REPO}/{ARCH}/{file}")
}

fn upstream_key_path(key: &str) -> Result<String> {
    // OBS uses the project mailbox in the basename, including its namespace colon.
    ensure!(
        key.ends_with(".rsa.pub")
            && key
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".:@_+-".contains(&byte)),
        "unsafe upstream APK signing key name"
    );
    Ok(publication_path(key))
}

fn config(text: &str) -> Result<String> {
    for directive in ["Type: apk", "Binarytype: apk", "Repotype: apk"] {
        ensure!(
            text.lines().any(|line| line == directive),
            "missing {directive}"
        );
    }
    normalize_config(text)
}

async fn index(
    run: &Run,
    side: Side,
    script: &Path,
    directory: &Path,
    reports: &Path,
) -> Result<String> {
    if matches!(side, Side::Upstream) {
        let payload = response(
            side.request(run, Method::GET, &publication_path(INDEX)),
            StatusCode::OK,
        )
        .await?
        .bytes()
        .await?;
        fs::write(directory.join(INDEX), payload)?;
        let key = run
            .exec(
                Command::new("python3")
                    .arg(script)
                    .arg("key")
                    .arg(directory),
            )
            .await?;
        let key = key.trim();
        let pem = upstream_text(run, &upstream_key_path(key)?).await?;
        fs::write(directory.join(key), pem)?;
    }
    // OBSR's bytes come from install-v1, where the real apk client authenticated
    // them with the key bound to the OBSR API. This is only a semantic view.
    let raw = run
        .private
        .join(format!("alpine-index.{}.raw.txt", side.label()));
    let normalized = run
        .exec(
            Command::new("python3")
                .arg(script)
                .arg(side.label())
                .arg(directory)
                .arg(&raw),
        )
        .await;
    if raw.is_file() {
        evidence(
            run,
            &reports.join(format!("index.{}.raw.txt", side.label())),
            &fs::read_to_string(raw)?,
        )?;
    }
    normalized
}

impl Run {
    /// Replay v1 on the pinned OBS server and compare its APK interfaces.
    pub(in crate::e2e) async fn alpine_oracle(&mut self, seeds: &[PathBuf]) -> Result<()> {
        ensure!(
            !seeds.is_empty(),
            "Alpine oracle needs verified base packages"
        );
        let work = self.private.join("alpine-oracle");
        let reports = self.artifacts.join("alpine-oracle");
        let fixtures = self.root.join("e2e/fixtures/alpine");
        let approved =
            fs::read_to_string(self.root.join("../obsr-buildrecipe/oracle/OBS_BUILD_REF"))?;
        let approved = approved
            .split_whitespace()
            .nth(1)
            .context("missing Alpine obs-build pin")?;
        prepare(self, &work, &reports).await?;
        let provenance: serde_json::Value =
            serde_json::from_slice(&fs::read(reports.join("provenance.json"))?)?;
        ensure!(
            provenance["images"]["obs_build_alpine_ref"].as_str() == Some(approved),
            "start the pinned Alpine OBS reference with OBSR_COMPAT_ALPINE=1 oracle/up.sh"
        );
        let upstream = work.join("upstream");
        fs::create_dir(&upstream)?;
        let candidate = self.private.join("apk/v1");
        provision_projects(self, &fixtures, BASE, PROJECT, seeds).await?;
        submit(self, &fixtures, &work).await?;
        let build = format!("/build/{PROJECT}/{REPO}/{ARCH}");
        published(self, &build, &reports).await?;
        self.refresh().await?;
        let script = fixtures.join("oracle/index.py");
        let left = package_bytes(self, Side::Upstream, &build, &upstream).await?;
        let right = package_bytes(self, Side::Obsr, &build, &candidate).await?;
        let upstream_index = index(self, Side::Upstream, &script, &upstream, &reports).await;
        let obsr_index = index(self, Side::Obsr, &script, &candidate, &reports).await;
        let upstream_headers = headers(self, &upstream).await?;
        let obsr_headers = headers(self, &candidate).await?;
        let mut diff = Differential::new(self, reports.clone());
        diff.compare_results("native-index", upstream_index, obsr_index)?;

        compare_text(
            &mut diff,
            &reports,
            "osc-targets",
            async |run, side| {
                let args = ["repos", PROJECT, "obsr-app"];
                match side {
                    Side::Upstream => upstream_osc(run, &work, &args, &work).await,
                    Side::Obsr => run.python_args(&args, Some(&work)).await,
                }
            },
            |_, text| {
                ensure!(
                    text.split_whitespace().eq([REPO, ARCH]),
                    "wrong Alpine osc target"
                );
                Ok(format!("{REPO} {ARCH}"))
            },
        )
        .await?;
        let config_path = format!("/build/{PROJECT}/{REPO}/_buildconfig");
        compare_text(
            &mut diff,
            &reports,
            "buildconfig",
            async |run, side| text(run, side, &config_path, None).await,
            |_, text| config(text),
        )
        .await?;
        compare_text(
            &mut diff,
            &reports,
            "osc-buildconfig",
            async |run, side| {
                let args = ["buildconfig", PROJECT, REPO];
                match side {
                    Side::Upstream => upstream_osc(run, &work, &args, &work).await,
                    Side::Obsr => run.python_args(&args, Some(&work)).await,
                }
            },
            |_, text| config(text),
        )
        .await?;
        let submitted = format!("{build}/_repository/_buildinfo");
        for (i, &(package, _, binaries)) in FIXTURES.iter().enumerate() {
            let path = format!("{build}/{package}");
            let stored = format!("{path}/_buildinfo");
            let normalize = |side, text: &str, stored| {
                let hashes = match side {
                    Side::Upstream => &upstream_headers,
                    Side::Obsr => &obsr_headers,
                };
                buildinfo(text, stored, package, binaries, hashes)
            };
            compare_text(
                &mut diff,
                &reports,
                &format!("buildinfo-get-{package}"),
                async |run, side| text(run, side, &stored, None).await,
                |side, text| normalize(side, text, true),
            )
            .await?;
            let recipe = fs::read(fixtures.join(package).join("APKBUILD"))?;
            fs::write(work.join("APKBUILD"), &recipe)?;
            let archive = exec::capture(
                Command::new("sh")
                    .current_dir(&work)
                    .args(["-c", "printf '%s\\n' APKBUILD | cpio -o -H newc"]),
                &diff.run.private,
            )
            .await?;
            ensure!(
                archive.status.success(),
                "packing Alpine APKBUILD for _buildinfo"
            );
            for (encoding, bytes) in [
                ("raw", recipe.as_slice()),
                ("newc", archive.stdout.as_slice()),
            ] {
                compare_text(
                    &mut diff,
                    &reports,
                    &format!("buildinfo-{encoding}-{package}"),
                    async |run, side| text(run, side, &submitted, Some(bytes)).await,
                    |side, text| normalize(side, text, false),
                )
                .await?;
            }
            compare_text(
                &mut diff,
                &reports,
                &format!("osc-buildinfo-{package}"),
                async |run, side| {
                    let args = [
                        "buildinfo",
                        "--no-debug-packages",
                        PROJECT,
                        "_repository",
                        REPO,
                        ARCH,
                        "APKBUILD",
                    ];
                    match side {
                        Side::Upstream => upstream_osc(run, &work, &args, &work).await,
                        Side::Obsr => run.python_args(&args, Some(&work)).await,
                    }
                },
                |side, text| normalize(side, text, false),
            )
            .await?;

            let packages = |side| match side {
                Side::Upstream => &left[i],
                Side::Obsr => &right[i],
            };
            compare_text(
                &mut diff,
                &reports,
                &format!("package-list-{package}"),
                async |run, side| text(run, side, &path, None).await,
                |side, text| package_inventory(text, packages(side)),
            )
            .await?;
            let mut selection = String::new();
            for name in binaries {
                selection.push_str("&binary=");
                selection.push_str(&filename(name));
            }
            diff.probe(
                &format!("package-cpio-{package}"),
                Method::GET,
                &format!("{path}?view=cpio{selection}"),
                StatusCode::OK,
                None,
                |side, body| {
                    let expected = packages(side);
                    let mut files = Vec::new();
                    cpio::for_each_member(body, |name, data| {
                        ensure!(
                            expected
                                .get(name)
                                .is_some_and(|bytes| bytes.as_slice() == data),
                            "unexpected APK or different cpio payload {name}"
                        );
                        files.push(name);
                        Ok(())
                    })?;
                    ensure!(
                        files
                            .iter()
                            .copied()
                            .eq(expected.keys().map(String::as_str)),
                        "wrong cpio order or missing APK"
                    );
                    Ok(files.join("\n"))
                },
            )
            .await?;
            for &name in binaries {
                let file = filename(name);
                diff.probe(
                    &format!("repository-by-name-{name}"),
                    Method::GET,
                    &format!("{build}/_repository/{name}"),
                    StatusCode::OK,
                    None,
                    |side, data| {
                        ensure!(
                            packages(side)[&file].as_slice() == data,
                            "repository by-name bytes differ for {file}"
                        );
                        Ok(file.clone())
                    },
                )
                .await?;
            }
        }
        let missing_recipe = fs::read(fixtures.join("oracle/APKBUILD.missing"))?;
        compare_text(
            &mut diff,
            &reports,
            "buildinfo-missing",
            async |run, side| text(run, side, &submitted, Some(&missing_recipe)).await,
            |_, text| missing(text),
        )
        .await?;
        diff.probe(
            "build-download-missing",
            Method::GET,
            &format!("{build}/_repository/{MISSING}"),
            StatusCode::NOT_FOUND,
            None,
            |_, body| xml_body(body),
        )
        .await?;
        diff.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_key_path_keeps_namespaced_key_in_publication_directory() -> Result<()> {
        let key = "obsr-e2e:alpine@private-6b2b015d.rsa.pub";
        assert_eq!(
            upstream_key_path(key)?,
            format!("/published/{PROJECT}/{REPO}/{ARCH}/{key}")
        );
        for unsafe_key in [
            "../key.rsa.pub",
            "obsr-e2e:/alpine.rsa.pub",
            r"obsr-e2e:\alpine.rsa.pub",
            "key%2fother.rsa.pub",
            "key?other.rsa.pub",
            "key#other.rsa.pub",
            "key.pem",
        ] {
            assert!(upstream_key_path(unsafe_key).is_err(), "{unsafe_key}");
        }
        Ok(())
    }

    #[test]
    fn normalizes_only_hashes_bound_to_each_reference_artifact() -> Result<()> {
        let lib = "0718745de9d7a6385f771b2e1b0313e4";
        let data = "5497b099fe2b8ea04ebb041a219510fa";
        let text = format!(
            r#"<buildinfo project="{PROJECT}" repository="{REPO}">
              <arch>{ARCH}</arch><file>APKBUILD</file><versrel>1.0-1</versrel>
              <subpack>obsr-app</subpack>
              <bdep name="obsr-lib" version="1.0" release="r1" project="{PROJECT}" repository="{REPO}" hdrmd5="{lib}"/>
              <bdep name="obsr-data" version="1.0" release="r1" project="{PROJECT}" repository="{REPO}" hdrmd5="{data}"/>
            </buildinfo>"#
        );
        let headers = Headers::from([("obsr-lib", lib.to_owned()), ("obsr-data", data.to_owned())]);
        let normalize = |text: &str, headers: &Headers| {
            buildinfo(text, true, "obsr-app", &["obsr-app"], headers)
        };
        let normalized = normalize(&text, &headers)?;
        let other_lib = "ee42638adeeb001243aacb3eb7848e4f";
        let other_text = text.replace(lib, other_lib);
        assert!(
            normalize(&other_text, &headers).is_err(),
            "wrong bdep hash matched"
        );
        let mut other_headers = headers;
        other_headers.insert("obsr-lib", other_lib.to_owned());
        assert_eq!(normalized, normalize(&other_text, &other_headers)?);
        let changed_flag =
            other_text.replace("name=\"obsr-lib\"", "name=\"obsr-lib\" notmeta=\"1\"");
        assert_ne!(normalized, normalize(&changed_flag, &other_headers)?);
        assert!(
            normalize(
                &other_text.replace("release=\"r1\"", "release=\"r2\""),
                &other_headers
            )
            .is_err()
        );
        Ok(())
    }
}
