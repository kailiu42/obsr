use std::{collections::BTreeSet, fs};

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use reqwest::{Method, RequestBuilder, StatusCode};
use roxmltree::{Document, Node};
use tokio::time::{sleep, timeout};

use crate::checksum::lowercase_hex;
use crate::e2e::Run;

const PROJECT: &str = "obsr-e2e:b12";
const PACKAGE: &str = "obsr-e2e-b12";
const SOURCE: &str = "/source/obsr-e2e:b12/obsr-e2e-b12";
const BUILD: &str = "/build/obsr-e2e:b12/standard/x86_64/obsr-e2e-b12";
const JOBS: &str = "/build/obsr-e2e:b12/standard/x86_64/_jobhistory?package=obsr-e2e-b12&limit=1";
const IMPOSSIBLE: &str = r#"<constraints><hardware><physicalmemory><size unit="G">1048576</size></physicalmemory></hardware></constraints>"#;
const SPEC: &str = r#"Name: obsr-e2e-b12
Version: 1
Release: 0
Summary: Disposable B12 build probe
License: MIT
BuildArch: noarch

%description
Observes the effective static build settings without consulting _constraints.

%build
set -eu
group=$(awk -F: '$1 == 0 {print $3}' /proc/self/cgroup)
cg=/sys/fs/cgroup$group
if [ ! -r "$cg/memory.max" ]; then cg=/sys/fs/cgroup; fi
read -r memory <"$cg/memory.max"
read -r quota period <"$cg/cpu.max"
echo "b12-effective: jobs=%{?_smp_mflags} memory=$memory cpu=$quota/$period" > effective
cat effective

%install
install -Dm644 effective %{buildroot}%{_datadir}/%{name}/effective

%files
%{_datadir}/%{name}/effective
"#;

/// Verify that opaque source revisions build with unchanged static execution settings.
pub(super) async fn run(run: &mut Run) -> Result<()> {
    run.refresh().await?;
    let status = run
        .admin_request(Method::DELETE, &format!("/source/{PROJECT}?force=1"))
        .send()
        .await?
        .status();
    ensure!(
        status.is_success() || status == StatusCode::NOT_FOUND,
        "deleting old B12 project: {status}"
    );
    let project_meta = format!("/source/{PROJECT}/_meta");
    put(
        run.admin_request(Method::PUT, &project_meta),
        &project_meta,
        "application/xml",
        format!(
            r#"<project name="{PROJECT}"><title>B12 constraints probe</title><description/><person userid="obsr-e2e" role="maintainer"/><publish><disable/></publish><repository name="standard"><path project="obsr-e2e:base" repository="standard"/><arch>x86_64</arch></repository></project>"#,
        ),
    )
    .await?;
    run.allow_containers(&[PROJECT]).await?;
    run.refresh().await?;
    let package_meta = format!("{SOURCE}/_meta");
    put(
        run.request(Method::PUT, &package_meta),
        &package_meta,
        "application/xml",
        format!(
            r#"<package name="{PACKAGE}" project="{PROJECT}"><title>B12 constraints probe</title><description/></package>"#,
        ),
    )
    .await?;
    check_command(run).await?;
    let spec_path = format!("{SOURCE}/{PACKAGE}.spec");
    put(
        run.request(Method::PUT, &spec_path),
        &spec_path,
        "application/octet-stream",
        SPEC,
    )
    .await?;

    let mut source_digests = BTreeSet::new();
    let constraints_path = format!("{SOURCE}/_constraints");
    let spec_digest = lowercase_hex(&Md5::digest(SPEC));
    let mut baseline = None;
    let mut previous_build = None;
    for (case, content) in [
        ("no-file", None),
        ("malformed-xml", Some(&b"<constraints></broken>"[..])),
        ("binary-nul", Some(&b"before\0after"[..])),
        ("non-utf8", Some(&b"\xff\xfeopaque"[..])),
        ("impossible", Some(IMPOSSIBLE.as_bytes())),
    ] {
        run.refresh().await?;
        if let Some(bytes) = content {
            put(
                run.request(Method::PUT, &constraints_path),
                &constraints_path,
                "application/octet-stream",
                bytes,
            )
            .await?;
        }
        let directory = run.get(SOURCE).await?;
        save_text(run, &format!("{case}-source.xml"), &directory)?;
        let doc = Document::parse(&directory)?;
        let (rev, md5) =
            source_revision(doc.root_element(), &spec_digest, content).context(case)?;
        ensure!(
            source_digests.insert(md5.to_owned()),
            "{case}: source revision reused srcmd5 {md5}"
        );
        let response = run
            .request(Method::GET, &format!("{constraints_path}?rev={rev}"))
            .send()
            .await?;
        let status = response.status();
        if let Some(expected) = content {
            ensure!(
                status == StatusCode::OK,
                "{case}: GET _constraints: {status}"
            );
            let downloaded = response.bytes().await?;
            fs::write(
                run.artifacts.join(format!("b12-{case}-constraints.bin")),
                &downloaded,
            )?;
            ensure!(downloaded == expected, "{case}: source bytes changed");
        } else {
            ensure!(
                status == StatusCode::NOT_FOUND,
                "baseline _constraints file did not return 404: {status}"
            );
        }

        previous_build = Some(build(run, case, md5, previous_build).await?);
        let log = run.get(&format!("{BUILD}/_log?nostream=1")).await?;
        save_text(run, &format!("{case}-build.log"), &log)?;
        let spec = effective_spec(&log).context(case)?;
        if let Some(expected) = baseline.as_deref() {
            ensure!(
                spec == expected,
                "{case}: effective settings changed: {expected} -> {spec}"
            );
        } else {
            baseline = Some(spec.to_owned());
        }
        download_rpm(run, case).await?;
    }
    Ok(())
}

async fn check_command(run: &Run) -> Result<()> {
    let path = format!(
        "/worker?cmd=checkconstraints&project={PROJECT}&package={PACKAGE}&repository=standard&arch=x86_64"
    );
    let anonymous = run
        .client
        .post(format!("{}{path}", run.api))
        .header("content-type", "application/xml")
        .body(IMPOSSIBLE)
        .send()
        .await?;
    let anonymous_status = anonymous.status();
    fs::write(
        run.artifacts.join("b12-checkconstraints-anonymous.status"),
        anonymous_status.as_str(),
    )?;
    ensure!(
        anonymous_status == StatusCode::UNAUTHORIZED,
        "anonymous checkconstraints: {anonymous_status}"
    );

    let authenticated = run
        .request(Method::POST, &path)
        .header("content-type", "application/xml")
        .body(IMPOSSIBLE)
        .send()
        .await?;
    let status = authenticated.status();
    let body = authenticated.text().await?;
    save_text(run, "checkconstraints-authenticated.xml", &body)?;
    ensure!(
        status == StatusCode::BAD_REQUEST,
        "authenticated checkconstraints: {status}"
    );
    let doc = Document::parse(&body)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("status")
            && root.attribute("code") == Some("unsupported")
            && root
                .children()
                .find(|n| n.has_tag_name("summary"))
                .and_then(|n| n.text())
                == Some("Unsupported: checkconstraints"),
        "authenticated checkconstraints did not report unsupported"
    );
    Ok(())
}

async fn put(
    request: RequestBuilder,
    path: &str,
    media: &str,
    body: impl Into<reqwest::Body>,
) -> Result<()> {
    let status = request
        .header("content-type", media)
        .body(body)
        .send()
        .await?
        .status();
    ensure!(status == StatusCode::OK, "PUT {path}: {status}");
    Ok(())
}

fn source_revision<'a>(
    root: Node<'a, '_>,
    spec_digest: &str,
    content: Option<&[u8]>,
) -> Result<(&'a str, &'a str)> {
    ensure!(root.has_tag_name("directory"), "not a source directory");
    let mut entries = root.children().filter(|n| n.has_tag_name("entry"));
    let first = entries.next().context("empty source directory")?;
    let second = entries.next();
    let (spec, file) = if first.attribute("name") == Some("_constraints") {
        (second.context("missing build spec")?, Some(first))
    } else {
        (first, second)
    };
    ensure!(
        entries.next().is_none()
            && spec.attribute("name") == Some("obsr-e2e-b12.spec")
            && spec.attribute("md5") == Some(spec_digest),
        "the fixture's build spec or source set changed"
    );
    match content {
        Some(bytes) => {
            let digest = lowercase_hex(&Md5::digest(bytes));
            ensure!(
                file.is_some_and(|n| n.attribute("name") == Some("_constraints")
                    && n.attribute("md5") == Some(digest.as_str())),
                "_constraints directory entry did not match uploaded bytes"
            );
        }
        None => ensure!(
            file.is_none(),
            "_constraints found in the baseline revision"
        ),
    }
    let revision = root
        .attribute("rev")
        .context("source directory has no revision")?;
    let digest = root
        .attribute("srcmd5")
        .context("source directory has no srcmd5")?;
    ensure!(
        digest.len() == 32 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid source directory srcmd5"
    );
    Ok((revision, digest))
}

async fn build(run: &mut Run, case: &str, md5: &str, previous: Option<u64>) -> Result<u64> {
    timeout(run.build_timeout, async {
        loop {
            run.refresh().await?;
            let xml = run.get(JOBS).await?;
            save_text(run, &format!("{case}-jobs.xml"), &xml)?;
            let doc = Document::parse(&xml)?;
            let root = doc.root_element();
            ensure!(root.has_tag_name("jobhistlist"), "not a job history");
            if let Some(job) = root.children().find(|n| {
                n.has_tag_name("jobhist")
                    && n.attribute("package") == Some(PACKAGE)
                    && n.attribute("srcmd5") == Some(md5)
            }) {
                let count = job
                    .attribute("bcnt")
                    .context("missing build count")?
                    .parse()?;
                ensure!(
                    previous.is_none_or(|old| count > old),
                    "{case}: build count did not advance"
                );
                let code = job.attribute("code").context("missing build outcome")?;
                if code != "succeeded" {
                    let log = run
                        .get(&format!("{BUILD}/_log?nostream=1"))
                        .await
                        .with_context(|| {
                            format!("{case}: failed to read log for {md5} ({code})")
                        })?;
                    save_text(run, &format!("{case}-build.log"), &log)?;
                }
                ensure!(code == "succeeded", "{case}: job for {md5} ended in {code}");
                return Ok(count);
            }
            sleep(run.poll).await;
        }
    })
    .await
    .with_context(|| format!("{case}: waiting for build of {md5}"))?
}

fn effective_spec(log: &str) -> Result<&str> {
    let mut probes = log
        .lines()
        .map(|line| line.split_once("] ").map_or(line, |(_, text)| text))
        .filter_map(|line| line.strip_prefix("b12-effective: "));
    let spec = probes
        .next()
        .context("missing effective build settings in log")?;
    ensure!(
        probes.next().is_none(),
        "more than one effective settings probe"
    );
    let (memory, cpu) = spec
        .strip_prefix("jobs=-j1 memory=")
        .and_then(|limits| limits.split_once(" cpu="))
        .context("missing static -j1 or cgroup limits")?;
    let (quota, period) = cpu.split_once('/').context("missing cgroup CPU period")?;
    let positive = |value: &str| value.parse::<u64>().is_ok_and(|number| number > 0);
    ensure!(
        (memory == "max" || positive(memory))
            && (quota == "max" || positive(quota))
            && positive(period),
        "invalid cgroup settings: {spec}"
    );
    Ok(spec)
}

async fn download_rpm(run: &Run, case: &str) -> Result<()> {
    let list = run.get(BUILD).await?;
    save_text(run, &format!("{case}-binaries.xml"), &list)?;
    let doc = Document::parse(&list)?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("binarylist"), "not a binary list");
    let mut matching = root
        .children()
        .filter(|n| n.has_tag_name("binary"))
        .filter_map(|n| n.attribute("filename"))
        .filter(|name| {
            name.starts_with("obsr-e2e-b12-1-")
                && name.ends_with(".noarch.rpm")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        });
    let name = matching.next().context("missing B12 RPM")?;
    ensure!(matching.next().is_none(), "more than one B12 RPM");
    let rpm = run
        .request(Method::GET, &format!("{BUILD}/{name}"))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    fs::write(run.artifacts.join(format!("b12-{case}-{name}")), &rpm)?;
    ensure!(
        rpm.starts_with(b"\xed\xab\xee\xdb") && rpm.get(96..100) == Some(b"\x8e\xad\xe8\x01"),
        "{case}: download is not an RPM"
    );
    Ok(())
}

fn save_text(run: &Run, file: &str, text: &str) -> Result<()> {
    fs::write(run.artifacts.join(format!("b12-{file}")), run.scrub(text))?;
    Ok(())
}
