#[path = "leap.rs"]
mod leap;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use reqwest::{Method, RequestBuilder, Response, StatusCode, Url};
use roxmltree::Document;
use sha2::Sha256;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::{sleep, timeout};

use crate::checksum::lowercase_hex;
use crate::e2e::{Run, exec::capture, publish};
use crate::token::ERROR_CODE;

const RPM: &str = "obsr-e2e-p2-marker";
const SPEC: &str = "obsr-e2e-p2-marker.spec";
const FIRST: &str = "2.0";
const NEXT: &str = "2.1";
const REPO: &str = "standard";
const ARCH: &str = "x86_64";
const OWNER: &str = "obsr-e2e";
const MANAGEMENT: &str = "/person/obsr-e2e/token";
const ARCHIVE: &[u8] =
    include_bytes!("../../../scenarios/p2-source/data/services/service-input.tar");
const CHAIN_SPEC: &str = include_str!("../../../scenarios/p2-source/data/services/chain.spec");
const CHAIN_PLAN: &str = include_str!("../../../e2e/fixtures/p2-source/service.xml");
const MARKER_SPEC: &str = include_str!("../../../e2e/fixtures/p2-source/obsr-e2e-p2-marker.spec");
const FIXTURE_CHECKSUM: &str = "a6592db98fa8c93071258cdb3ffd1e48d7752c557ae93f8e454400f064595a87";
const WRONG_CHECKSUM: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const BAD_CHECKSUM: &str = r#"
  <service name="extract_file">
    <param name="archive">verify-input.tar</param>
    <param name="files">q0/payload.txt</param>
  </service>
  <service name="verify_file">
    <param name="file">_service:extract_file:payload.txt</param>
    <param name="verifier">sha256</param>
    <param name="checksum">0000000000000000000000000000000000000000000000000000000000000000</param>
  </service>
"#;
const FAILURE_STEPS: [(&str, &str); 5] = [
    ("verify", BAD_CHECKSUM),
    ("download", r#"<service name="download_files"/>"#),
    (
        "recompress",
        r#"<service name="recompress"><param name="file">absent.tar</param><param name="compression">gz</param></service>"#,
    ),
    (
        "extract",
        r#"<service name="extract_file"><param name="archive">verify-input.tar</param><param name="files">q0/absent.txt</param></service>"#,
    ),
    (
        "set-version",
        r#"<service name="set_version"><param name="file">absent.spec</param><param name="version">2.0</param></service>"#,
    ),
];
const PAYLOAD: &[u8] = b"The source-service chain preserves these bytes.\n";
const DOWNLOADED: &str = "_service:download_files:service-input.tar";
const RECOMPRESSED: &str = "_service:recompress:download_files:service-input.tar.gz";
const EXTRACTED: &str = "_service:extract_file:payload.txt";
const VERSIONED: &str = "_service:set_version:obsr-e2e-p2-marker.spec";
const REPOMD: [&str; 3] = ["repomd.xml", "repomd.xml.asc", "repomd.xml.key"];
const REQUEST: Duration = Duration::from_secs(30);
const TRANSFER: Duration = Duration::from_secs(120);
const SERVICE: Duration = Duration::from_secs(360);
const PUBLISH: Duration = Duration::from_secs(600);
const BASE: &str = "obsr-e2e:base";
const SLFO: &str = "SUSE:SLFO:1.2";
const LEAP_BACKEND: &str = "registry.opensuse.org/obs/server/unstable/containers/containers/openbuildservice/backend@sha256:5402041cd9d6d9c086de29dacc2736302d75bbb837263bce93988cfbc073c7b7";
const LEAP_REFERENCE_RPMS: &str =
    include_str!("../../../tests/fixtures/p2-source/leap/reference-rpms.lock");
const LEAP_REFERENCE_SERVICES: &str =
    include_str!("../../../tests/fixtures/p2-source/leap/reference-services.sh");
const LEAP_ASSIGNMENT_RPMS: &str =
    include_str!("../../../../obsr-scheduler/tests/data/buildtime_rpms/rpms.lock");

struct Projects {
    source: String,
    release: String,
    denied: String,
    aggregate: String,
}

struct Token {
    id: u64,
    operation: &'static str,
    authorization: HeaderValue,
}

#[derive(Default)]
struct Snapshot(BTreeMap<String, Vec<u8>>);

impl Snapshot {
    fn put(&mut self, name: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        self.0.insert(name.into(), bytes.into());
    }

    fn unchanged(&self, current: &Self, action: &str) -> Result<()> {
        for (name, before) in &self.0 {
            let after = current
                .0
                .get(name)
                .with_context(|| format!("{action}: {name} disappeared from snapshot"))?;
            ensure!(before == after, "{action}: {name} changed");
        }
        for name in current.0.keys() {
            ensure!(self.0.contains_key(name), "{action}: {name} appeared");
        }
        Ok(())
    }
}

struct Evidence(BufWriter<File>);

impl Evidence {
    fn record(&mut self, text: &str) -> Result<()> {
        writeln!(self.0, "{text}")?;
        self.0.flush()?;
        Ok(())
    }

    fn snapshot(&mut self, label: &str, snapshot: &Snapshot) -> Result<()> {
        for (name, bytes) in &snapshot.0 {
            self.record(&format!(
                "{label}\t{name}\t{}",
                lowercase_hex(&Md5::digest(bytes))
            ))?;
        }
        Ok(())
    }
}

impl Run {
    /// Compare Leap buildtime source services on the upstream reference and OBSR.
    pub(in crate::e2e) async fn p2_leap(&mut self) -> Result<()> {
        let run = tempfile::Builder::new()
            .prefix("p2-leap-")
            .tempdir_in(&self.private)?;
        let scope = run
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .context("missing Leap run name")?;
        let mut evidence = Evidence(BufWriter::new(File::create(
            self.artifacts.join("p2-leap-evidence.tsv"),
        )?));
        evidence.record("target\tformat\tphase\tresult\tdetails")?;
        let mut failures = Vec::new();
        let obsr = self.p2_leap_obsr(run.path(), scope, &mut evidence).await;
        self.leap_outcome(&mut evidence, "obsr", "-", "target", obsr, &mut failures)?;
        let upstream = self.p2_leap_upstream(run.path(), &mut evidence).await;
        self.leap_outcome(
            &mut evidence,
            "upstream",
            "-",
            "target",
            upstream,
            &mut failures,
        )?;
        ensure!(
            failures.is_empty(),
            "Leap comparison failed: {}",
            failures.join("; ")
        );
        evidence.record("comparison\tall\tarchive-and-installed-payload\tok\t")
    }

    async fn p2_leap_obsr(
        &mut self,
        work: &Path,
        scope: &str,
        evidence: &mut Evidence,
    ) -> Result<()> {
        let project = format!("obsr-e2e:{scope}");
        self.login_admin().await?;
        let status = self
            .admin_request(Method::GET, &format!("/source/{project}/_meta"))
            .timeout(REQUEST)
            .send()
            .await?
            .status();
        ensure!(
            status == StatusCode::NOT_FOUND,
            "refusing to use {project}: preflight returned {status}"
        );
        // The scheduler checks both the service closure's digests and its
        // origin. An arbitrary base project with the same binaries cannot replace SLFO.
        let result = async {
            self.p2_project(&project, OWNER, true, &[SLFO, BASE], &[])
                .await
                .context("creating Leap project; the isolated OBSR must have the seeded SLFO buildtime repository")?;
            self.allow_containers(&[&project]).await?;
            self.p2_leap_obsr_packages(work, &project, evidence).await
        }
        .await;
        let cleanup = self.p2_delete_projects(&[&project]).await;
        match (result, cleanup) {
            (Ok(()), result) | (result, Ok(())) => result,
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("Leap cleanup also failed: {cleanup:#}")))
            }
        }
    }

    async fn p2_leap_obsr_packages(
        &mut self,
        work: &Path,
        project: &str,
        evidence: &mut Evidence,
    ) -> Result<()> {
        let mut submitted = Vec::new();
        let mut failures = Vec::new();
        for format in leap::Format::ALL {
            match self.p2_leap_submit(project, format, evidence).await {
                Ok(revision) => submitted.push((format, revision)),
                Err(error) => self.leap_outcome(
                    evidence,
                    "obsr",
                    format.suffix(),
                    "submit-and-readback",
                    Err(error),
                    &mut failures,
                )?,
            }
        }
        if !submitted.is_empty() {
            self.p2_leap_check_repository().await?;
        }
        let mut enabled = Vec::new();
        for (format, revision) in submitted {
            let result = self.p2_package(project, &leap::package(format), true).await;
            if result.is_ok() {
                enabled.push((format, revision));
            }
            self.leap_outcome(
                evidence,
                "obsr",
                format.suffix(),
                "enable-build",
                result,
                &mut failures,
            )?;
        }
        for (format, revision) in enabled {
            let result = self
                .p2_leap_build(work, project, format, &revision, evidence)
                .await;
            self.leap_outcome(
                evidence,
                "obsr",
                format.suffix(),
                "build-and-products",
                result,
                &mut failures,
            )?;
        }
        ensure!(failures.is_empty(), "{}", failures.join("; "));
        Ok(())
    }

    async fn p2_leap_check_repository(&self) -> Result<()> {
        let path = format!("/build/{SLFO}/{REPO}/{ARCH}/_repository");
        let xml = self
            .p2_get(&path)
            .await
            .context("reading the seeded Leap buildtime RPM repository")?;
        let doc = Document::parse(&xml)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("binarylist"),
            "{path} did not return a binary list"
        );
        let filenames: std::collections::HashSet<_> = root
            .children()
            .filter(|node| node.has_tag_name("binary"))
            .filter_map(|node| node.attribute("filename"))
            .collect();
        let mut missing = Vec::new();
        for line in LEAP_ASSIGNMENT_RPMS
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let [project, _, _, _, name, _, version, release, arch, _] = fields.as_slice() else {
                bail!("invalid Leap buildtime assignment lock row");
            };
            ensure!(
                *project == SLFO,
                "Leap buildtime assignment requires an additional origin: {project}"
            );
            let nevra = format!("{name}-{version}-{release}.{arch}.rpm");
            let alias = format!("{name}.rpm");
            if !filenames.contains(nevra.as_str()) && !filenames.contains(alias.as_str()) {
                missing.push(*name);
            }
        }
        ensure!(
            missing.is_empty(),
            "seed and supplement {path} before enabling builds; missing {}",
            missing.join(", ")
        );
        Ok(())
    }

    async fn p2_leap_submit(
        &mut self,
        project: &str,
        format: leap::Format,
        evidence: &mut Evidence,
    ) -> Result<LeapRevision> {
        let package = leap::package(format);
        let inputs = leap::inputs(format)?;
        let path = format!("/source/{project}/{package}");
        self.p2_package(project, &package, false).await?;
        for (name, data) in &inputs {
            self.p2_put(&format!("{path}/{name}?rev=upload"), false, data.clone())
                .await?;
        }
        let endpoint = format!("{path}?cmd=commit&comment=P2%20Leap%20fixture");
        let response = self
            .request(Method::POST, &endpoint)
            .timeout(REQUEST)
            .send()
            .await?;
        let committed = checked_bytes(response, &endpoint).await?;
        let document = Document::parse(std::str::from_utf8(&committed)?)?;
        let root = document.root_element();
        ensure!(
            root.has_tag_name("revision"),
            "commit did not return a source revision"
        );
        let rev = root
            .attribute("rev")
            .context("commit returned no revision number")?;
        ensure!(
            rev.parse::<u64>()? > 0,
            "commit returned a nonpositive revision"
        );
        evidence.record(&format!(
            "obsr\t{}\tsubmit\tok\t{project}/{package} rev={rev}",
            format.suffix()
        ))?;

        let xml = self.p2_get(&format!("{path}?rev={rev}&expand=1")).await?;
        let doc = Document::parse(&xml)?;
        let dir = doc.root_element();
        ensure!(
            dir.has_tag_name("directory") && dir.attribute("rev") == Some(rev),
            "expanded source list does not identify committed revision {rev}"
        );
        let names = dir
            .children()
            .filter(|node| node.has_tag_name("entry"))
            .map(|node| node.attribute("name"))
            .collect::<Vec<_>>();
        ensure!(
            names.len() == inputs.len()
                && inputs
                    .iter()
                    .all(|(name, _)| names.contains(&Some(name.as_str()))),
            "expanded source has missing or unexpected inputs: {names:?}"
        );
        for (name, data) in &inputs {
            ensure!(
                self.p2_bytes(&format!("{path}/{name}?rev={rev}")).await? == *data,
                "committed {name} bytes differ at rev {rev}"
            );
        }
        let md5 = dir
            .attribute("srcmd5")
            .context("no expanded build source srcmd5")?;
        evidence.record(&format!(
            "obsr\t{}\tsource-readback\tok\trev={rev} srcmd5={md5} service-sha256={} obscpio-sha256={}",
            format.suffix(), leap_digest(&inputs[0].1), leap_digest(&inputs[2].1)
        ))?;
        Ok(LeapRevision {
            rev: rev.into(),
            md5: md5.into(),
        })
    }

    async fn p2_leap_build(
        &mut self,
        work: &Path,
        project: &str,
        format: leap::Format,
        revision: &LeapRevision,
        evidence: &mut Evidence,
    ) -> Result<()> {
        let package = leap::package(format);
        let target = format!("/build/{project}/{REPO}/{ARCH}");
        let jobs = format!("{target}/_jobhistory?package={package}&limit=1");
        let result =
            format!("/build/{project}/_result?repository={REPO}&arch={ARCH}&package={package}");
        let job = timeout(self.build_timeout, async {
            loop {
                self.refresh().await?;
                if let Some(job) = leap::revision_job(
                    &self.p2_get(&jobs).await?,
                    &package,
                    &revision.rev,
                    &revision.md5,
                )? {
                    return Ok::<_, anyhow::Error>(job);
                }
                sleep(self.p2_poll()).await;
            }
        })
        .await;
        let (count, code) = match job {
            Ok(job) => job?,
            Err(error) => {
                let result = self
                    .p2_get(&result)
                    .await
                    .unwrap_or_else(|error| format!("unavailable ({error:#})"));
                return Err(error).with_context(|| {
                    format!(
                        "waiting for {package} rev={} at {}; last _result: {}",
                        revision.rev,
                        revision.md5,
                        self.scrub(&result)
                    )
                });
            }
        };
        evidence.record(&format!(
            "obsr\t{}\tterminal-build\t{code}\trev={} srcmd5={} bcnt={count}",
            format.suffix(),
            revision.rev,
            revision.md5
        ))?;
        ensure!(code == "succeeded", "{package} build finished with {code}");

        let path = format!("{target}/{package}");
        let xml = self.p2_get(&path).await?;
        let doc = Document::parse(&xml)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("binarylist"),
            "{path} did not return a binary list"
        );
        let names = leap::rpm_names(
            format,
            root.children()
                .filter(|node| node.has_tag_name("binary"))
                .filter_map(|node| node.attribute("filename")),
        )?;
        let outputs = work.join(format!("obsr-{}", format.suffix()));
        fs::create_dir(&outputs)?;
        for name in [names.source, names.binary] {
            fs::write(
                outputs.join(name),
                self.p2_bytes(&format!("{path}/{name}")).await?,
            )?;
        }
        self.p2_leap_verify("obsr", format, &outputs, &names, evidence)
            .await
    }

    async fn p2_leap_upstream(&self, work: &Path, evidence: &mut Evidence) -> Result<()> {
        let cache = std::env::var_os("OBSR_P2_LEAP_RPM_CACHE").context(
            "set OBSR_P2_LEAP_RPM_CACHE to the prepared builder buildtime fixture cache",
        )?;
        let rpms = work.join("reference-rpms");
        fs::create_dir(&rpms)?;
        for line in LEAP_REFERENCE_RPMS
            .lines()
            .filter(|line| !line.starts_with('#'))
        {
            let (digest, name) = line.split_once(' ').context("invalid reference RPM lock")?;
            let bytes = fs::read(Path::new(&cache).join(name))
                .with_context(|| format!("reading pinned service RPM {name}"))?;
            ensure!(leap_digest(&bytes) == digest, "wrong SHA-256 for {name}");
            fs::write(rpms.join(name), bytes)?;
        }

        let metadata = fs::metadata(work)?;
        let ids = [
            format!("RUN_UID={}", metadata.uid()),
            format!("RUN_GID={}", metadata.gid()),
        ];
        let status = fs::read_to_string("/proc/self/status")?;
        let cpu = status
            .lines()
            .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
            .and_then(|list| list.trim().split([',', '-']).next())
            .context("could not select an allowed CPU for the upstream reference")?;
        let mut failures = Vec::new();
        for format in leap::Format::ALL {
            let attempt = work.join(format!("upstream-{}", format.suffix()));
            let result = self
                .p2_leap_reference(format, &attempt, &rpms, cpu, &ids, evidence)
                .await;
            self.leap_outcome(
                evidence,
                "upstream",
                format.suffix(),
                "build-and-products",
                result,
                &mut failures,
            )?;
        }
        ensure!(failures.is_empty(), "{}", failures.join("; "));
        Ok(())
    }

    async fn p2_leap_reference(
        &self,
        format: leap::Format,
        attempt: &Path,
        rpms: &Path,
        cpu: &str,
        ids: &[String; 2],
        evidence: &mut Evidence,
    ) -> Result<()> {
        let sources = attempt.join("SOURCES");
        fs::create_dir_all(&sources)?;
        fs::create_dir(attempt.join("home"))?;
        fs::write(
            attempt.join("reference-services.sh"),
            LEAP_REFERENCE_SERVICES,
        )?;
        for (name, bytes) in leap::inputs(format)? {
            fs::write(sources.join(name), bytes)?;
        }
        let mut services = Command::new(&self.engine);
        services
            .args([
                "run",
                "--rm",
                "--pull=never",
                "--network",
                "none",
                "--cpuset-cpus",
                cpu,
            ])
            .arg("--env")
            .arg(&ids[0])
            .arg("--env")
            .arg(&ids[1])
            .args(["--entrypoint", "/bin/bash", "--volume"])
            .arg(format!(
                "{}:/replay/attempt:rw,Z",
                attempt.canonicalize()?.display()
            ))
            .arg("--volume")
            .arg(format!(
                "{}:/replay/rpms:ro,Z",
                rpms.canonicalize()?.display()
            ))
            .args([LEAP_BACKEND, "/replay/attempt/reference-services.sh"]);
        self.exec(&mut services)
            .await
            .context("upstream runservices")?;
        evidence.record(&format!(
            "upstream\t{}\tbuildtime-services\tok\t{LEAP_BACKEND}",
            format.suffix()
        ))?;

        let package = leap::package(format);
        let mut build = Command::new("bwrap");
        build
            .args([
                "--unshare-all",
                "--die-with-parent",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/var/tmp",
                "--dir",
                "/etc",
                "--proc",
                "/proc",
                "--bind",
            ])
            .arg(attempt)
            .args([
                "/work",
                "--chdir",
                "/work",
                "--setenv",
                "HOME",
                "/work/home",
                "--setenv",
                "LC_ALL",
                "C",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "/usr/bin/rpmbuild",
                "-ba",
                "--define",
                "_topdir /work",
            ])
            .arg(format!("/work/SOURCES/{package}.spec"));
        self.exec(&mut build)
            .await
            .context("isolated upstream rpmbuild")?;
        evidence.record(&format!(
            "upstream\t{}\tterminal-build\tsucceeded\t",
            format.suffix()
        ))?;

        let binary = format!("{package}-1.0-1.noarch.rpm");
        let source = format!("{package}-1.0-1.src.rpm");
        let outputs = attempt.join("products");
        fs::create_dir(&outputs)?;
        for (from, name) in [("RPMS/noarch", &binary), ("SRPMS", &source)] {
            fs::rename(attempt.join(from).join(name), outputs.join(name))
                .with_context(|| format!("missing upstream RPM {name}"))?;
        }
        let names = leap::rpm_names(format, [binary.as_str(), source.as_str()])?;
        self.p2_leap_verify("upstream", format, &outputs, &names, evidence)
            .await
    }

    async fn p2_leap_verify(
        &self,
        target: &str,
        format: leap::Format,
        work: &Path,
        names: &leap::RpmNames<'_>,
        evidence: &mut Evidence,
    ) -> Result<()> {
        let expected = leap::package(format);
        let source = work.join(names.source);
        let binary = work.join(names.binary);
        let kind = self
            .exec(
                Command::new("rpm")
                    .args(["-qp", "--qf", "%{NAME}:%{SOURCEPACKAGE}"])
                    .arg(&source),
            )
            .await?;
        ensure!(
            kind == format!("{expected}:1"),
            "{} is not the expected source RPM",
            names.source
        );
        let archive_name = format.archive();
        let spec = format!("{expected}.spec");
        let cpio = self.leap_rpm_cpio(&source).await?;
        let mut archive = None;
        let mut seen_spec = false;
        crate::cpio::for_each_member(&cpio, |name, bytes| {
            let name = name.strip_prefix("./").unwrap_or(name);
            if name == archive_name {
                ensure!(
                    archive.replace(bytes).is_none(),
                    "duplicate SRPM source archive"
                );
            } else {
                ensure!(name == spec && !seen_spec, "unexpected SRPM member {name}");
                seen_spec = true;
            }
            Ok(())
        })?;
        ensure!(seen_spec, "missing SRPM spec {spec}");
        let archive = archive.context("missing generated source archive in SRPM")?;
        let path = work.join(&archive_name);
        fs::write(&path, archive)?;
        format.verify_archive(&path).await?;
        evidence.record(&format!(
            "{target}\t{}\tsrpm-archive\tok\t{archive_name} sha256={} srpm-sha256={}",
            format.suffix(),
            leap_digest(archive),
            leap_digest(&fs::read(source)?)
        ))?;
        if target == "obsr" {
            evidence.record(&format!("obsr\t{}\tbuildtime-services\tok\tverified generated Source0 in the revision's SRPM", format.suffix()))?;
        }

        let metadata = self
            .exec(
                Command::new("rpm")
                    .args([
                        "-qp",
                        "--qf",
                        "%{NAME}:%{ARCH}\n[%{FILENAMES} %{FILEMODES:perms}\n]",
                    ])
                    .arg(&binary),
            )
            .await?;
        ensure!(
            metadata == format!("{expected}:noarch\n{} -rw-r--r--\n", leap::INSTALLED),
            "wrong binary RPM metadata"
        );
        let cpio = self.leap_rpm_cpio(&binary).await?;
        let mut found = false;
        crate::cpio::for_each_member(&cpio, |name, bytes| {
            ensure!(!found, "duplicate binary RPM member {name}");
            leap::verify_installed(name, bytes)?;
            found = true;
            Ok(())
        })?;
        ensure!(found, "binary RPM has no installed payload");
        evidence.record(&format!(
            "{target}\t{}\tbinary-rpm\tok\t{} payload-sha256={} rpm-sha256={}",
            format.suffix(),
            leap::INSTALLED,
            leap_digest(leap::PAYLOAD),
            leap_digest(&fs::read(binary)?)
        ))
    }

    async fn leap_rpm_cpio(&self, path: &Path) -> Result<Vec<u8>> {
        let out = capture(Command::new("rpm2cpio").arg(path), &self.private).await?;
        ensure!(
            out.status.success(),
            "rpm2cpio {}: {}",
            path.display(),
            self.scrub(&String::from_utf8_lossy(&out.stderr))
        );
        Ok(out.stdout)
    }

    fn leap_outcome(
        &self,
        evidence: &mut Evidence,
        target: &str,
        format: &str,
        phase: &str,
        result: Result<()>,
        failures: &mut Vec<String>,
    ) -> Result<()> {
        match result {
            Ok(()) => evidence.record(&format!("{target}\t{format}\t{phase}\tok\t")),
            Err(error) => {
                let error = self.scrub(&format!("{error:#}"));
                evidence.record(&format!(
                    "{target}\t{format}\t{phase}\tfailed\t{}",
                    error.replace(['\t', '\n', '\r'], " ")
                ))?;
                failures.push(format!("{target}/{format}/{phase}: {error}"));
                Ok(())
            }
        }
    }

    /// Exercise source services, operation tokens and RPM transfers against the disposable API.
    ///
    /// # Errors
    /// Fails on incompatible HTTP responses, observable state changes, or unsettled work.
    pub(in crate::e2e) async fn p2_rpm(&mut self) -> Result<()> {
        let url = self
            .p2_source_url
            .as_ref()
            .context("missing P2 fixture URL")?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path().ends_with("/service-input.tar"),
            "P2 fixture must be a credential-free HTTPS service-input.tar URL"
        );
        let original = CHAIN_SPEC
            .lines()
            .find_map(|line| line.strip_prefix("Source0: "))
            .context("missing locked fixture URL")?;
        let service_spec = CHAIN_SPEC.replace(original, url.as_str());
        let run = tempfile::Builder::new()
            .prefix("p2-rpm-")
            .tempdir_in(&self.private)?;
        let scope = run
            .path()
            .file_name()
            .and_then(|n| n.to_str())
            .context("missing P2 run name")?;
        let names = Projects {
            source: format!("obsr-e2e:{scope}-source"),
            release: format!("obsr-e2e:{scope}-release"),
            denied: format!("obsr-e2e:{scope}-denied"),
            aggregate: format!("obsr-e2e:{scope}-aggregate"),
        };
        let mut evidence = Evidence(BufWriter::new(File::create(
            self.artifacts.join("p2-rpm-evidence.tsv"),
        )?));
        let mut owned = Vec::new();
        let result = self
            .p2_rpm_checks(
                &names,
                scope,
                &service_spec,
                run.path(),
                &mut owned,
                &mut evidence,
            )
            .await;
        let cleanup = self.p2_rpm_cleanup(scope, &owned).await;
        match (result, cleanup) {
            (Ok(()), result) | (result, Ok(())) => result,
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("P2 cleanup also failed: {cleanup:#}")))
            }
        }
    }

    async fn p2_rpm_checks<'a>(
        &mut self,
        names: &'a Projects,
        scope: &str,
        service_spec: &str,
        work: &Path,
        owned: &mut Vec<&'a str>,
        evidence: &mut Evidence,
    ) -> Result<()> {
        // Cross-project release applies only to freshly owned, configured targets.
        for project in [
            &names.release,
            &names.denied,
            &names.aggregate,
            &names.source,
        ] {
            let is_source = project == &names.source;
            let enabled = is_source || project == &names.aggregate;
            let targets = if is_source {
                &[names.release.as_str(), names.denied.as_str()][..]
            } else {
                &[]
            };
            let path = format!("/source/{project}/_meta");
            let status = self
                .admin_request(Method::GET, &path)
                .timeout(REQUEST)
                .send()
                .await?
                .status();
            ensure!(
                status == StatusCode::NOT_FOUND,
                "refusing to use {project}: preflight returned {status}"
            );
            // Check ownership before writing; still clean up a project if the
            // server created it but the PUT response was interrupted.
            owned.push(project);
            let bases = if is_source { &[BASE][..] } else { &[] };
            self.p2_project(project, OWNER, enabled, bases, targets)
                .await?;
        }
        self.allow_containers(&[&names.source, &names.aggregate])
            .await?;

        let source_path = source(&names.source);
        self.p2_services(
            &names.source,
            scope,
            &source_path,
            service_spec,
            work,
            evidence,
        )
        .await
        .context("ordered source-service chain and runservice token")?;

        for (project, suffix) in [
            (&names.source, "source"),
            (&names.release, "release"),
            (&names.denied, "denied"),
            (&names.aggregate, "aggregate"),
        ] {
            let key_dir = format!("{scope}-{suffix}");
            self.pin_project_key(project, &key_dir).await?;
            let key = fs::read_to_string(self.private.join(&key_dir).join("fingerprint"))?;
            evidence.record(&format!("project-key\t{project}\t{key}"))?;
        }

        // The package already contains a settled service tree. No generated
        // file is uploaded by QA: obs-build must use the service spec and source.
        self.p2_package(&names.source, RPM, true).await?;
        let first = self.p2_build(&names.source, None, evidence).await?;

        let rebuild = self.p2_token("rebuild", &names.source, RPM, scope).await?;
        self.p2_trigger_ok(&rebuild).await?;
        let rebuilt = self.p2_build(&names.source, Some(first), evidence).await?;
        ensure!(rebuilt > first, "rebuild did not settle a new job");
        self.p2_token_state(&rebuild, &names.source, RPM, scope)
            .await?;
        self.p2_wait_publish(&[&names.source], FIRST).await?;
        let mut before = self.p2_rpm_snapshot(&names.source, FIRST, true).await?;
        before.put(
            "jobs",
            self.p2_get(&jobs(&names.source)).await?.into_bytes(),
        );
        self.p2_revoke_and_reject(&rebuild).await?;
        for _ in 0..3 {
            sleep(self.p2_poll().max(Duration::from_secs(1))).await;
            self.refresh().await?;
            let mut after = self.p2_rpm_snapshot(&names.source, FIRST, true).await?;
            after.put(
                "jobs",
                self.p2_get(&jobs(&names.source)).await?.into_bytes(),
            );
            before.unchanged(&after, "revoked rebuild")?;
        }
        evidence.snapshot("revoked-rebuild-unchanged", &before)?;

        let release = self.p2_token("release", &names.source, RPM, scope).await?;
        self.p2_trigger_ok(&release).await?;
        self.p2_token_state(&release, &names.source, RPM, scope)
            .await?;
        self.p2_wait_publish(&[&names.release, &names.denied], FIRST)
            .await?;
        let marker1 = marker(FIRST);
        let destinations = [&names.release, &names.denied];
        let mut snapshots = Vec::new();
        for target in destinations {
            let snapshot = self.p2_rpm_snapshot(target, FIRST, false).await?;
            ensure!(
                snapshot.0[EXTRACTED] == PAYLOAD
                    && snapshot.0[VERSIONED] == rendered_spec(FIRST).as_bytes(),
                "manual release did not copy the effective service tree to {target}"
            );
            evidence.snapshot(&format!("manual-release-{target}"), &snapshot)?;
            snapshots.push(snapshot);
        }

        let failed_rev = 6;
        self.p2_failed_publication(
            &names.source,
            &format!("{scope}-source"),
            &work.join("retained"),
            failed_rev,
            &marker1,
            evidence,
        )
        .await?;

        let marker2 = marker(NEXT);
        let next_rev = failed_rev + 1;
        self.p2_put(
            &format!("{source_path}/_service"),
            true,
            CHAIN_PLAN.replace("@VERSION@", NEXT),
        )
        .await?;
        self.p2_wait_service(&source_path, next_rev, "succeeded", evidence)
            .await?;
        let next = self.p2_service_snapshot(&source_path, next_rev).await?;
        validate_service(&next, service_spec, NEXT, work).await?;
        evidence.snapshot("service-next-generation", &next)?;
        self.p2_build(&names.source, None, evidence).await?;
        // Keep both release edges configured and both snapshots present, but
        // remove the token owner's write role on exactly one destination.
        self.login_admin().await?;
        self.p2_project(&names.denied, "bob", false, &[], &[])
            .await?;
        self.p2_wait_publish(&[&names.denied], FIRST).await?;
        snapshots[1] = self.p2_rpm_snapshot(&names.denied, FIRST, false).await?;
        ensure!(
            snapshots[1].0[EXTRACTED] == PAYLOAD
                && snapshots[1].0[VERSIONED] == rendered_spec(FIRST).as_bytes(),
            "denied destination has no existing first-generation service source"
        );
        evidence.snapshot("denied-destination-before-trigger", &snapshots[1])?;
        self.p2_trigger_error(&release, &[], "permission_denied")
            .await?;
        self.p2_check_destinations(destinations, &snapshots, "multi-target-denied", evidence)
            .await?;

        self.p2_revoke(&release).await?;
        // Select the still-authorized target so the revoked credential, not
        // the denied project, is the only reason this second call fails.
        self.p2_trigger_error(
            &release,
            &[
                ("repository", REPO),
                ("targetproject", &names.release),
                ("targetrepository", REPO),
            ],
            "invalid_token",
        )
        .await?;
        self.p2_check_destinations(destinations, &snapshots, "release-revoked", evidence)
            .await?;

        let source_key = fs::read(self.private.join(format!("{scope}-source/fingerprint")))?;
        let release_key = fs::read(self.private.join(format!("{scope}-release/fingerprint")))?;
        ensure!(
            source_key != release_key,
            "release and source keys are identical"
        );
        let release_dir = work.join("release");
        self.p2_verify_repo(
            &names.release,
            &format!("{scope}-release"),
            &release_dir,
            &snapshots[0],
            &marker1,
            FIRST,
        )
        .await
        .context("verifying and installing the manually released RPM")?;

        self.p2_wait_publish(&[&names.source], NEXT).await?;
        let origin = self.p2_rpm_binaries(&names.source, NEXT).await?;
        self.p2_package(&names.aggregate, RPM, true).await?;
        self.p2_put(
            &format!("{}/_aggregate", source(&names.aggregate)),
            true,
            format!(
                r#"<aggregatelist resign="true"><aggregate project="{}"><package>{RPM}</package><nosources/><repository source="{REPO}" target="{REPO}"/></aggregate></aggregatelist>"#,
                names.source,
            ),
        )
        .await?;
        self.p2_wait_publish(&[&names.aggregate], NEXT).await?;
        let aggregate = self.p2_rpm_binaries(&names.aggregate, NEXT).await?;
        evidence.snapshot("aggregate-resign", &aggregate)?;
        let aggregate_key = fs::read(self.private.join(format!("{scope}-aggregate/fingerprint")))?;
        ensure!(
            source_key != aggregate_key,
            "aggregate and source keys are identical"
        );
        ensure!(
            origin.0["hello.rpm"] != aggregate.0["hello.rpm"],
            "aggregate did not re-sign the source RPM"
        );
        self.p2_verify_repo(
            &names.aggregate,
            &format!("{scope}-aggregate"),
            &work.join("aggregate"),
            &aggregate,
            &marker2,
            NEXT,
        )
        .await
        .context("verifying aggregate re-sign and installing the aggregated RPM")?;
        evidence.record("manual-release-and-aggregate-installed")
    }

    async fn p2_failed_publication(
        &mut self,
        project: &str,
        key_dir: &str,
        work: &Path,
        revision: u64,
        first_marker: &[u8],
        evidence: &mut Evidence,
    ) -> Result<()> {
        let name = marker_rpm(&self.p2_get(&build(project)).await?, FIRST)?
            .context("first-generation marker RPM missing before checksum failure")?;
        let url = publish::repository_url(&self.p2_get("/configuration").await?, project)?;
        let before = public_rpm_snapshot(&self.client, &url, &name).await?;
        let path = source(project);
        let plan = CHAIN_PLAN.replace("@VERSION@", FIRST);
        let wrong_plan = plan.replace(FIXTURE_CHECKSUM, WRONG_CHECKSUM);
        ensure!(
            wrong_plan != plan,
            "missing pinned checksum in the service plan"
        );
        self.p2_put(&format!("{path}/_service"), true, wrong_plan)
            .await?;
        self.p2_wait_service(&path, revision, "failed", evidence)
            .await?;

        let raw = self.p2_get(&format!("{path}?rev={revision}")).await?;
        let directory = Document::parse(&raw)?;
        let root = directory.root_element();
        ensure!(
            root.has_tag_name("directory")
                && root.attribute("rev").and_then(|rev| rev.parse().ok()) == Some(revision),
            "did not read the exact failed source revision {revision}"
        );
        ensure!(
            !root.children().any(|entry| {
                entry.has_tag_name("entry")
                    && entry
                        .attribute("name")
                        .is_some_and(|name| name.starts_with("_service:"))
            }),
            "failed revision {revision} listed partial service outputs"
        );
        // The download ran before the bad checksum was checked; even that
        // output must be unavailable through the failed expanded revision.
        for endpoint in [
            format!("{path}?rev={revision}&expand=1"),
            format!("{path}/{DOWNLOADED}?rev={revision}&expand=1"),
        ] {
            let response = self
                .request(Method::GET, &endpoint)
                .timeout(REQUEST)
                .send()
                .await?;
            ensure!(
                response.status() == StatusCode::BAD_REQUEST,
                "{endpoint}: {}",
                response.status()
            );
            assert_source_failure(&response.text().await?)?;
        }

        // Fetch from the pinned public URLs, not the build API: its current
        // source revision and status can legitimately change on failure.
        let after = public_rpm_snapshot(&self.client, &url, &name).await?;
        before.unchanged(&after, "failed service publication")?;
        self.p2_verify_repo(project, key_dir, work, &after, first_marker, FIRST)
            .await
            .context("verifying and installing the retained first-generation marker RPM")?;
        evidence.snapshot("failed-service-preserved-publication-installed", &after)
    }

    async fn p2_services(
        &mut self,
        project: &str,
        scope: &str,
        chain: &str,
        spec: &str,
        work: &Path,
        evidence: &mut Evidence,
    ) -> Result<()> {
        self.p2_package(project, RPM, false).await?;
        self.p2_put(&format!("{chain}/chain.spec"), false, spec.to_owned())
            .await?;
        self.p2_put(&format!("{chain}/{SPEC}"), false, MARKER_SPEC.as_bytes())
            .await?;
        self.p2_put(
            &format!("{chain}/_service"),
            true,
            CHAIN_PLAN.replace("@VERSION@", FIRST),
        )
        .await?;
        let first = self
            .p2_wait_service(chain, 3, "succeeded", evidence)
            .await?;
        let baseline = self.p2_service_snapshot(chain, 3).await?;
        validate_service(&baseline, spec, FIRST, work).await?;
        evidence.snapshot("service-succeeded", &baseline)?;

        let token = self.p2_token("runservice", project, RPM, scope).await?;
        self.p2_trigger_ok(&token).await?;
        let second = self
            .p2_wait_service(chain, 4, "succeeded", evidence)
            .await?;
        ensure!(
            first != second,
            "runservice reused the original attempt identity"
        );
        let rerun = self.p2_service_snapshot(chain, 4).await?;
        validate_service(&rerun, spec, FIRST, work).await?;
        evidence.snapshot("runservice-succeeded", &rerun)?;
        self.p2_token_state(&token, project, RPM, scope).await?;

        const DELIVERY: &[u8] = br#"{"event":"p2-rpm-runservice"}"#;
        const AFTER_REVOKE: &[u8] = br#"{"event":"p2-rpm-runservice-after-revoke"}"#;
        let signature = webhook_signature(&token, DELIVERY).await?;
        self.p2_webhook(&token, DELIVERY, &signature, StatusCode::OK, "ok")
            .await?;
        let third = self
            .p2_wait_service(chain, 5, "succeeded", evidence)
            .await?;
        ensure!(
            third != first && third != second,
            "signed webhook did not settle a fresh attempt"
        );
        let signed = self.p2_service_snapshot(chain, 5).await?;
        validate_service(&signed, spec, FIRST, work).await?;
        let before = self.p2_source_snapshot(chain).await?;
        self.p2_webhook(
            &token,
            DELIVERY,
            &signature,
            StatusCode::CONFLICT,
            "duplicate_trigger",
        )
        .await?;
        before.unchanged(
            &self.p2_source_snapshot(chain).await?,
            "duplicate signed delivery",
        )?;
        evidence.snapshot("webhook-duplicate-unchanged", &before)?;

        self.p2_revoke_and_reject(&token).await?;
        let fresh = webhook_signature(&token, AFTER_REVOKE).await?;
        self.p2_webhook(
            &token,
            AFTER_REVOKE,
            &fresh,
            StatusCode::FORBIDDEN,
            "invalid_token",
        )
        .await?;
        sleep(self.p2_poll()).await;
        before.unchanged(&self.p2_source_snapshot(chain).await?, "revoked runservice")?;
        evidence.snapshot("revoked-runservice-and-webhook-unchanged", &before)?;

        // Use separate packages so each failure is attributable to its chosen
        // service and cannot advance the successful build candidate.
        for (name, steps) in FAILURE_STEPS {
            self.p2_service_failure(project, name, steps, spec, evidence)
                .await
                .with_context(|| format!("{name} service failure"))?;
        }
        signed.unchanged(
            &self.p2_service_snapshot(chain, 5).await?,
            "failed service runs",
        )?;
        evidence.snapshot("failed-services-preserved-prior-tree", &signed)
    }

    async fn p2_service_failure(
        &mut self,
        project: &str,
        name: &str,
        steps: &str,
        spec: &str,
        evidence: &mut Evidence,
    ) -> Result<()> {
        let package = format!("{name}-failure");
        let failing = format!("/source/{project}/{package}");
        self.p2_package(project, &package, false).await?;
        if name == "download" {
            let missing = spec.replace("service-input.tar", "p2-source-missing-input.tar");
            ensure!(
                missing != spec,
                "download fixture did not name service-input.tar"
            );
            self.p2_put(&format!("{failing}/chain.spec"), false, missing)
                .await?;
        } else {
            self.p2_put(&format!("{failing}/verify-input.tar"), false, ARCHIVE)
                .await?;
        }
        self.p2_put(
            &format!("{failing}/_service"),
            true,
            format!("<services>{steps}</services>"),
        )
        .await?;
        self.p2_wait_service(&failing, 2, "failed", evidence)
            .await?;
        let failed = self.p2_source_snapshot(&failing).await?;
        for (method, path) in [
            (Method::POST, format!("{failing}?cmd=waitservice")),
            (Method::POST, format!("{failing}?cmd=mergeservice")),
            (Method::GET, format!("{failing}/{EXTRACTED}?rev=2&expand=1")),
        ] {
            let response = self.request(method, &path).timeout(REQUEST).send().await?;
            ensure!(
                response.status() == StatusCode::BAD_REQUEST,
                "{path}: {}",
                response.status()
            );
            assert_source_failure(&response.text().await?)?;
        }
        failed.unchanged(
            &self.p2_source_snapshot(&failing).await?,
            "rejected failed-service merge",
        )?;
        let doc = Document::parse(std::str::from_utf8(&failed.0["source"])?)?;
        ensure!(
            !doc.root_element().children().any(|n| {
                n.has_tag_name("entry")
                    && n.attribute("name")
                        .is_some_and(|name| name.starts_with("_service:"))
            }),
            "failed service exposed a partial generated file"
        );
        evidence.snapshot(&format!("{name}-failed-merge-unchanged"), &failed)
    }

    async fn p2_wait_service(
        &mut self,
        path: &str,
        revision: u64,
        expected: &str,
        evidence: &mut Evidence,
    ) -> Result<String> {
        timeout(SERVICE, async {
            loop {
                self.refresh().await?;
                let xml = self.p2_get(path).await?;
                let doc = Document::parse(&xml)?;
                let root = doc.root_element();
                let rev: u64 = root
                    .attribute("rev")
                    .context("no service source revision")?
                    .parse()?;
                ensure!(rev <= revision, "unexpected newer service revision: {rev}");
                if rev == revision
                    && let Some(service) = root
                        .children()
                        .find(|node| node.has_tag_name("serviceinfo"))
                    && let Some(code @ ("succeeded" | "failed")) = service.attribute("code")
                {
                    let error = service.attribute("error").unwrap_or_default();
                    ensure!(code == expected, "service revision {rev}: {code}: {error}");
                    if expected == "failed" {
                        ensure!(
                            error == "invalid source service input",
                            "not a service input failure: {error}"
                        );
                    }
                    let mark = service
                        .attribute("xsrcmd5")
                        .context("no settled service mark")?;
                    ensure!(
                        mark.len() == 32 && mark.bytes().all(|b| b.is_ascii_hexdigit()),
                        "invalid service mark"
                    );
                    evidence.record(&format!("service\t{path}\t{rev}\t{code}\t{mark}\t{error}"))?;
                    return Ok(mark.to_owned());
                }
                sleep(self.p2_poll()).await;
            }
        })
        .await
        .with_context(|| format!("waiting for service revision {revision}"))?
    }

    async fn p2_service_snapshot(&self, path: &str, rev: u64) -> Result<Snapshot> {
        let mut snapshot = Snapshot::default();
        for name in [DOWNLOADED, RECOMPRESSED, EXTRACTED, VERSIONED] {
            snapshot.put(
                name,
                self.p2_bytes(&format!("{path}/{name}?rev={rev}&expand=1"))
                    .await?,
            );
        }
        snapshot.put(
            "raw",
            self.p2_get(&format!("{path}?rev={rev}"))
                .await?
                .into_bytes(),
        );
        snapshot.put(
            "expanded",
            self.p2_get(&format!("{path}?rev={rev}&expand=1"))
                .await?
                .into_bytes(),
        );
        snapshot.put(
            "download-spec",
            self.p2_bytes(&format!("{path}/chain.spec?rev={rev}"))
                .await?,
        );
        snapshot.put(
            "uploaded-spec",
            self.p2_bytes(&format!("{path}/{SPEC}?rev={rev}")).await?,
        );
        Ok(snapshot)
    }

    async fn p2_source_snapshot(&self, path: &str) -> Result<Snapshot> {
        let mut snapshot = Snapshot::default();
        snapshot.put("source", self.p2_bytes(path).await?);
        snapshot.put("history", self.p2_bytes(&format!("{path}/_history")).await?);
        Ok(snapshot)
    }

    async fn p2_build(
        &mut self,
        project: &str,
        newer_than: Option<u64>,
        evidence: &mut Evidence,
    ) -> Result<u64> {
        let xml = self
            .p2_get(&format!("{}?expand=1", source(project)))
            .await?;
        let directory = Document::parse(&xml)?;
        let root = directory.root_element();
        for generated in [EXTRACTED, VERSIONED] {
            ensure!(
                root.children()
                    .any(|n| n.has_tag_name("entry") && n.attribute("name") == Some(generated)),
                "expanded build input is missing {generated}"
            );
        }
        let md5 = root
            .attribute("srcmd5")
            .context("no expanded build source srcmd5")?;
        timeout(self.build_timeout, async {
            loop {
                self.refresh().await?;
                let history = self.p2_get(&jobs(project)).await?;
                if let Some((bcnt, status)) = matching_job(&history, md5, newer_than)? {
                    evidence.record(&format!("marker-job\t{project}\t{md5}\t{bcnt}\t{status}"))?;
                    ensure!(status == "succeeded", "marker RPM build ended in {status}");
                    return Ok(bcnt);
                }
                sleep(self.p2_poll()).await;
            }
        })
        .await
        .with_context(|| format!("waiting for marker job for {project} at {md5}"))?
    }

    async fn p2_wait_publish(&mut self, projects: &[&str], version: &str) -> Result<()> {
        timeout(PUBLISH, async {
            for project in projects {
                loop {
                    self.refresh().await?;
                    let xml = self.p2_get(&result_path(project)).await?;
                    if publish::is_published(&xml, project)?
                        && marker_rpm(&self.p2_get(&build(project)).await?, version)?.is_some()
                    {
                        break;
                    }
                    sleep(self.p2_poll()).await;
                }
            }
            Ok(())
        })
        .await
        .context("waiting for marker RPM repository publication")?
    }

    async fn p2_rpm_binaries(&self, project: &str, version: &str) -> Result<Snapshot> {
        let build = build(project);
        let xml = self.p2_get(&build).await?;
        let name = marker_rpm(&xml, version)?.context("marker RPM missing from the binary list")?;
        let rpm = self.p2_bytes(&format!("{build}/{name}")).await?;
        let config = self.p2_get("/configuration").await?;
        let url = publish::repository_url(&config, project)?;
        let mut snapshot = public_rpm_snapshot(&self.client, &url, &name).await?;
        ensure!(
            rpm == snapshot.0["hello.rpm"],
            "published marker RPM differs from the build artifact"
        );
        snapshot.put("binary-list", xml.into_bytes());
        Ok(snapshot)
    }

    async fn p2_rpm_snapshot(
        &self,
        project: &str,
        version: &str,
        expand: bool,
    ) -> Result<Snapshot> {
        let path = source(project);
        let mut snapshot = self.p2_source_snapshot(&path).await?;
        let query = if expand { "?expand=1" } else { "" };
        for name in [EXTRACTED, VERSIONED] {
            snapshot.put(name, self.p2_bytes(&format!("{path}/{name}{query}")).await?);
        }
        snapshot.put("result", self.p2_bytes(&result_path(project)).await?);
        snapshot
            .0
            .extend(self.p2_rpm_binaries(project, version).await?.0);
        Ok(snapshot)
    }

    async fn p2_check_destinations(
        &mut self,
        destinations: [&String; 2],
        before: &[Snapshot],
        action: &str,
        evidence: &mut Evidence,
    ) -> Result<()> {
        sleep(self.p2_poll()).await;
        self.refresh().await?;
        for (project, previous) in destinations.into_iter().zip(before) {
            previous.unchanged(&self.p2_rpm_snapshot(project, FIRST, false).await?, action)?;
            evidence.snapshot(&format!("{action}-{project}"), previous)?;
        }
        Ok(())
    }

    async fn p2_verify_repo(
        &self,
        project: &str,
        key_dir: &str,
        work: &Path,
        snapshot: &Snapshot,
        marker: &[u8],
        version: &str,
    ) -> Result<()> {
        fs::create_dir(work)?;
        for name in ["hello.rpm", "repository.url"].into_iter().chain(REPOMD) {
            fs::write(
                work.join(name),
                snapshot.0.get(name).context("missing artifact")?,
            )?;
        }
        fs::write(work.join("marker.txt"), marker)?;
        fs::copy(
            self.private.join(key_dir).join("project.asc"),
            work.join("pubkey.asc"),
        )?;
        if let Some(ca) = &self.ca {
            fs::copy(ca, work.join("ca.crt"))?;
        }
        let image = self.pinned_image("leap")?;
        for (script, args) in [
            ("e2e/container/verify-signature.sh", &["rpm"][..]),
            ("e2e/container/verify-signature.sh", &["repomd"][..]),
            ("e2e/fixtures/p2-source/verify-marker.sh", &[version][..]),
        ] {
            let mut command = Command::new(&self.engine);
            command.args(["run", "--rm", "--network", "host"]);
            if let Some(host) = publish::loopback_host(&self.download_url) {
                command.arg("--add-host").arg(host);
            }
            mount(&mut command, work, "/input")?;
            mount(&mut command, &self.root.join(script), "/verify.sh")?;
            command
                .arg(&image)
                .args(["/bin/sh", "/verify.sh"])
                .args(args);
            self.exec(&mut command)
                .await
                .with_context(|| format!("{project}: {script}"))?;
        }
        Ok(())
    }

    async fn p2_project(
        &self,
        name: &str,
        maintainer: &str,
        enabled: bool,
        bases: &[&str],
        targets: &[&str],
    ) -> Result<()> {
        let build = if enabled {
            ""
        } else {
            "<build><disable/></build>"
        };
        let path: String = bases
            .iter()
            .map(|project| format!(r#"<path project="{project}" repository="{REPO}"/>"#))
            .collect();
        let releases: String = targets
            .iter()
            .map(|project| {
                format!(
                    r#"<releasetarget project="{project}" repository="{REPO}" trigger="manual"/>"#
                )
            })
            .collect();
        let metadata = format!(
            r#"<project name="{name}"><title>P2 RPM fixture</title><description/><person userid="{maintainer}" role="maintainer"/>{build}<repository name="{REPO}">{path}{releases}<arch>{ARCH}</arch></repository></project>"#
        );
        let url = format!("/source/{name}/_meta");
        let response = self
            .admin_request(Method::PUT, &url)
            .timeout(REQUEST)
            .header("content-type", "application/xml")
            .body(metadata)
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "writing {url}: {}",
            response.status()
        );
        Ok(())
    }

    async fn p2_package(&mut self, project: &str, package: &str, build: bool) -> Result<()> {
        self.refresh().await?;
        let flag = if build {
            ""
        } else {
            "<build><disable/></build>"
        };
        self.p2_put(
            &format!("/source/{project}/{package}/_meta"),
            true,
            format!(r#"<package name="{package}" project="{project}"><title>P2 RPM fixture</title><description/>{flag}</package>"#),
        )
        .await
    }

    async fn p2_put(&self, path: &str, xml: bool, body: impl Into<reqwest::Body>) -> Result<()> {
        let media = if xml {
            "application/xml"
        } else {
            "application/octet-stream"
        };
        let status = self
            .request(Method::PUT, path)
            .timeout(REQUEST)
            .header("content-type", media)
            .body(body)
            .send()
            .await?
            .status();
        ensure!(status == StatusCode::OK, "PUT {path}: {status}");
        Ok(())
    }

    async fn p2_get(&self, path: &str) -> Result<String> {
        Ok(String::from_utf8(self.p2_bytes(path).await?)?)
    }

    async fn p2_bytes(&self, path: &str) -> Result<Vec<u8>> {
        checked_bytes(
            self.request(Method::GET, path)
                .timeout(REQUEST)
                .send()
                .await?,
            path,
        )
        .await
    }

    async fn p2_token(
        &mut self,
        operation: &'static str,
        project: &str,
        package: &str,
        scope: &str,
    ) -> Result<Token> {
        self.refresh().await?;
        let url = self.p2_token_url(
            MANAGEMENT,
            &[
                ("operation", operation),
                ("project", project),
                ("package", package),
                ("description", scope),
            ],
        )?;
        let response = send_token(self.client.post(url).bearer_auth(&self.token)).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "{operation} token creation: {}",
            response.status()
        );
        ensure!(
            response
                .headers()
                .get("cache-control")
                .is_some_and(|v| v == "no-store"),
            "token creation response is cacheable"
        );
        let body = token_body(response).await?;
        let document = token_xml(&body)?;
        let root = document.root_element();
        ensure!(
            root.has_tag_name("status") && root.attribute("code") == Some("ok"),
            "token create did not return success"
        );
        let data = |name| {
            root.children()
                .find(|n| n.has_tag_name("data") && n.attribute("name") == Some(name))
                .and_then(|n| n.text())
        };
        let id = data("id")
            .and_then(|v| v.parse().ok())
            .filter(|id| *id > 0)
            .context("missing created token ID")?;
        let value = data("token")
            .filter(|v| !v.is_empty())
            .context("missing created token credential")?;
        let mut authorization = HeaderValue::from_str(&format!("Token {value}"))
            .map_err(|_| anyhow::anyhow!("invalid operation credential"))?;
        authorization.set_sensitive(true);
        Ok(Token {
            id,
            operation,
            authorization,
        })
    }

    async fn p2_token_state(
        &mut self,
        token: &Token,
        project: &str,
        package: &str,
        scope: &str,
    ) -> Result<()> {
        self.refresh().await?;
        let body = self.p2_token_list().await?;
        let document = token_xml(&body)?;
        let entry = scoped_tokens(&document, scope)
            .find(|n| n.attribute("id").and_then(|id| id.parse().ok()) == Some(token.id))
            .context("created token missing from owner list")?;
        ensure!(
            entry.attribute("kind") == Some(token.operation)
                && entry.attribute("project") == Some(project)
                && entry.attribute("package") == Some(package)
                && entry.attribute("string") == Some("********")
                && entry.attribute("enabled") == Some("true")
                && entry
                    .attribute("triggered_at")
                    .is_some_and(|v| !v.is_empty()),
            "token list did not report a masked, successfully triggered bound token"
        );
        Ok(())
    }

    async fn p2_token_list(&self) -> Result<String> {
        let response = send_token(self.request(Method::GET, MANAGEMENT)).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "listing operation tokens: {}",
            response.status()
        );
        token_body(response).await
    }

    fn p2_token_url(&self, path: &str, query: &[(&str, &str)]) -> Result<Url> {
        let mut url = Url::parse(&format!("{}{path}", self.api))?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        Ok(url)
    }

    fn p2_trigger(&self, token: &Token, selection: &[(&str, &str)]) -> Result<RequestBuilder> {
        let url = self.p2_token_url(&format!("/trigger/{}", token.operation), selection)?;
        Ok(self
            .client
            .post(url)
            .header(AUTHORIZATION, token.authorization.clone()))
    }

    async fn p2_trigger_ok(&self, token: &Token) -> Result<()> {
        expect_trigger(self.p2_trigger(token, &[])?, StatusCode::OK, "ok")
            .await
            .with_context(|| format!("{} trigger", token.operation))
    }

    async fn p2_trigger_error(
        &self,
        token: &Token,
        selection: &[(&str, &str)],
        code: &str,
    ) -> Result<()> {
        expect_trigger(
            self.p2_trigger(token, selection)?,
            StatusCode::FORBIDDEN,
            code,
        )
        .await
        .with_context(|| format!("{} trigger", token.operation))
    }

    async fn p2_webhook(
        &self,
        token: &Token,
        payload: &'static [u8],
        signature: &HeaderValue,
        status: StatusCode,
        code: &str,
    ) -> Result<()> {
        let url = self.p2_token_url("/trigger/webhook", &[("id", &token.id.to_string())])?;
        let request = self
            .client
            .post(url)
            .header("x-obs-signature", signature.clone())
            .body(payload);
        expect_trigger(request, status, code)
            .await
            .context("signed webhook")
    }

    async fn p2_revoke(&mut self, token: &Token) -> Result<()> {
        self.refresh().await?;
        let response =
            send_token(self.request(Method::DELETE, &format!("{MANAGEMENT}/{}", token.id))).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "revoking {} token: {}",
            token.operation,
            response.status()
        );
        Ok(())
    }

    async fn p2_revoke_and_reject(&mut self, token: &Token) -> Result<()> {
        self.p2_revoke(token).await?;
        self.p2_trigger_error(token, &[], "invalid_token").await
    }

    async fn p2_rpm_cleanup(&mut self, scope: &str, projects: &[&str]) -> Result<()> {
        let tokens = async {
            self.refresh().await?;
            let body = self.p2_token_list().await?;
            let document = token_xml(&body)?;
            ensure!(
                document.root_element().has_tag_name("directory"),
                "invalid token list"
            );
            let mut failed = false;
            for token in scoped_tokens(&document, scope) {
                let id = token
                    .attribute("id")
                    .and_then(|id| id.parse::<u64>().ok())
                    .context("invalid cleanup token ID")?;
                let deleted =
                    send_token(self.request(Method::DELETE, &format!("{MANAGEMENT}/{id}"))).await;
                failed |= !deleted.is_ok_and(|response| response.status() == StatusCode::OK);
            }
            ensure!(!failed, "could not revoke all scoped operation tokens");
            let after = self.p2_token_list().await?;
            let after = token_xml(&after)?;
            ensure!(
                after.root_element().has_tag_name("directory")
                    && scoped_tokens(&after, scope).next().is_none(),
                "scoped tokens remain after cleanup"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        self.p2_delete_projects(projects).await?;
        tokens
    }

    async fn p2_delete_projects(&mut self, projects: &[&str]) -> Result<()> {
        if !projects.is_empty() {
            self.login_admin()
                .await
                .context("refreshing cleanup administrator")?;
        }
        let mut failed = Vec::new();
        for project in projects.iter().rev() {
            let result = self
                .admin_request(Method::DELETE, &format!("/source/{project}?force=1"))
                .timeout(REQUEST)
                .send()
                .await;
            if !result.is_ok_and(|response| {
                response.status().is_success() || response.status() == StatusCode::NOT_FOUND
            }) {
                failed.push(*project);
            }
        }
        if !failed.is_empty() {
            bail!("could not delete {}", failed.join(", "));
        }
        Ok(())
    }

    fn p2_poll(&self) -> Duration {
        self.poll.max(Duration::from_millis(250))
    }
}

struct LeapRevision {
    rev: String,
    md5: String,
}

fn leap_digest(data: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(data))
}

fn source(project: &str) -> String {
    format!("/source/{project}/{RPM}")
}

fn build(project: &str) -> String {
    format!("/build/{project}/{REPO}/{ARCH}/{RPM}")
}

fn jobs(project: &str) -> String {
    format!("/build/{project}/{REPO}/{ARCH}/_jobhistory?package={RPM}&limit=1")
}

fn result_path(project: &str) -> String {
    format!("/build/{project}/_result?repository={REPO}&arch={ARCH}&package={RPM}")
}

fn marker(generation: &str) -> Vec<u8> {
    let mut result = format!("generation {generation}\n").into_bytes();
    result.extend(PAYLOAD);
    result
}

fn rendered_spec(version: &str) -> String {
    MARKER_SPEC
        .replace("Version: 1.0", &format!("Version: {version}"))
        .replace("Release: 1", "Release: 0")
}

fn marker_rpm(xml: &str, version: &str) -> Result<Option<String>> {
    let doc = Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("binarylist"),
        "not an OBS build binary list"
    );
    let prefix = format!("{RPM}-{version}-");
    let mut names = root
        .children()
        .filter(|n| n.has_tag_name("binary"))
        .filter_map(|n| n.attribute("filename"))
        .filter(|name| {
            name.starts_with(&prefix)
                && name.ends_with(".noarch.rpm")
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'+'))
        });
    let name = names.next();
    ensure!(names.next().is_none(), "more than one current marker RPM");
    Ok(name.map(str::to_owned))
}

fn matching_job(xml: &str, md5: &str, newer_than: Option<u64>) -> Result<Option<(u64, String)>> {
    let doc = Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(root.has_tag_name("jobhistlist"), "not an OBS job history");
    let Some(job) = root
        .children()
        .rfind(|n| n.has_tag_name("jobhist") && n.attribute("package") == Some(RPM))
    else {
        return Ok(None);
    };
    if job.attribute("srcmd5") != Some(md5) {
        return Ok(None);
    }
    let bcnt = job
        .attribute("bcnt")
        .context("missing build count")?
        .parse()?;
    if newer_than.is_some_and(|before| bcnt <= before) {
        return Ok(None);
    }
    Ok(Some((
        bcnt,
        job.attribute("code").context("missing result code")?.into(),
    )))
}

async fn validate_service(
    snapshot: &Snapshot,
    spec: &str,
    version: &str,
    work: &Path,
) -> Result<()> {
    ensure!(
        snapshot.0[DOWNLOADED] == ARCHIVE,
        "wrong downloaded tar bytes"
    );
    ensure!(
        snapshot.0[EXTRACTED] == PAYLOAD,
        "wrong extracted payload bytes"
    );
    ensure!(
        snapshot.0["download-spec"] == spec.as_bytes(),
        "service overwrote the download recipe"
    );
    ensure!(
        snapshot.0["uploaded-spec"] == MARKER_SPEC.as_bytes(),
        "service overwrote the uploaded build recipe"
    );
    ensure!(
        snapshot.0[VERSIONED] == rendered_spec(version).as_bytes(),
        "wrong set_version output"
    );
    let gzip = work.join("recompressed.tar.gz");
    fs::write(&gzip, &snapshot.0[RECOMPRESSED])?;
    let output = capture(Command::new("gzip").arg("-dc").arg(gzip), work).await?;
    ensure!(
        output.status.success() && output.stdout == ARCHIVE,
        "recompressed tar does not reproduce downloaded tar"
    );
    Ok(())
}

fn assert_source_failure(xml: &str) -> Result<()> {
    let doc = Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("status")
            && root
                .children()
                .any(|n| n.has_tag_name("summary")
                    && n.text() == Some("invalid source service input")),
        "expected the settled service failure in the HTTP response"
    );
    Ok(())
}

fn mount(command: &mut Command, source: &Path, target: &str) -> Result<()> {
    command.arg("--mount").arg(format!(
        "type=bind,source={},target={target},readonly",
        source.canonicalize()?.display()
    ));
    Ok(())
}

async fn checked_bytes(response: Response, label: &str) -> Result<Vec<u8>> {
    ensure!(
        response.status() == StatusCode::OK,
        "{label}: {}",
        response.status()
    );
    let bytes = response.bytes().await?;
    ensure!(!bytes.is_empty(), "{label}: empty response");
    Ok(bytes.to_vec())
}

async fn public_rpm_snapshot(client: &reqwest::Client, url: &str, name: &str) -> Result<Snapshot> {
    let mut snapshot = Snapshot::default();
    let rpm = checked_bytes(
        client
            .get(format!("{url}/noarch/{name}"))
            .timeout(REQUEST)
            .send()
            .await?,
        "published marker RPM",
    )
    .await?;
    snapshot.put("hello.rpm", rpm);
    snapshot.put("repository.url", url.as_bytes());
    for name in REPOMD {
        let bytes = checked_bytes(
            client
                .get(format!("{url}/repodata/{name}"))
                .timeout(REQUEST)
                .send()
                .await?,
            name,
        )
        .await?;
        snapshot.put(name, bytes);
    }
    Ok(snapshot)
}

async fn send_token(request: RequestBuilder) -> Result<Response> {
    request
        .timeout(TRANSFER)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("operation token request failed"))
}

async fn expect_trigger(request: RequestBuilder, status: StatusCode, code: &str) -> Result<()> {
    let response = send_token(request).await?;
    ensure!(
        response.status() == status,
        "expected {status} {code}, got {}",
        response.status()
    );
    ensure!(
        status == StatusCode::OK
            || response
                .headers()
                .get(ERROR_CODE)
                .is_some_and(|value| value == code),
        "missing trigger error header {code}"
    );
    let body = token_body(response).await?;
    let doc = token_xml(&body)?;
    ensure!(
        doc.root_element().has_tag_name("status")
            && doc.root_element().attribute("code") == Some(code),
        "trigger XML did not report {code}"
    );
    Ok(())
}

async fn webhook_signature(token: &Token, payload: &[u8]) -> Result<HeaderValue> {
    const SIGN: &str = "import hmac, sys\n\
                        key, body = sys.stdin.buffer.read().split(b'\\n', 1)\n\
                        sys.stdout.write('sha256=' + hmac.digest(key, body, 'sha256').hex())";
    let key = token
        .authorization
        .as_bytes()
        .strip_prefix(b"Token ")
        .context("missing token credential")?;
    let output = timeout(Duration::from_secs(10), async {
        let mut process = Command::new("python3")
            .args(["-I", "-c", SIGN])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut pipe = process
            .stdin
            .take()
            .context("missing private webhook signer pipe")?;
        pipe.write_all(key).await?;
        pipe.write_all(b"\n").await?;
        pipe.write_all(payload).await?;
        drop(pipe);
        Ok::<_, anyhow::Error>(process.wait_with_output().await?)
    })
    .await
    .context("webhook signing timed out")??;
    ensure!(
        output.status.success()
            && output.stdout.len() == 71
            && output.stdout.starts_with(b"sha256=")
            && output.stdout[7..].iter().all(u8::is_ascii_hexdigit),
        "webhook signing failed"
    );
    let mut signature = HeaderValue::from_bytes(&output.stdout)
        .map_err(|_| anyhow::anyhow!("invalid webhook signature header"))?;
    signature.set_sensitive(true);
    Ok(signature)
}

async fn token_body(response: Response) -> Result<String> {
    response
        .text()
        .await
        .map_err(|_| anyhow::anyhow!("could not read operation token response"))
}

fn token_xml(body: &str) -> Result<Document<'_>> {
    Document::parse(body).map_err(|_| anyhow::anyhow!("invalid operation token response XML"))
}

fn scoped_tokens<'a, 'input>(
    document: &'a Document<'input>,
    scope: &'a str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'input>> {
    document
        .root_element()
        .children()
        .filter(move |n| n.has_tag_name("entry") && n.attribute("description") == Some(scope))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::extract::{Request, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::any;
    use tokio::net::TcpListener;

    use super::{Snapshot, matching_job, public_rpm_snapshot};

    #[tokio::test]
    async fn failed_publication_rejects_deletion_and_replacement() -> anyhow::Result<()> {
        type Files = Arc<Mutex<BTreeMap<&'static str, &'static str>>>;

        async fn artifact(State(files): State<Files>, request: Request) -> Response {
            let files = files.lock().expect("publication fixture lock");
            match files.get(request.uri().path()) {
                Some(&bytes) => bytes.into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }

        let name = "obsr-e2e-p2-marker-2.0-1.noarch.rpm";
        let rpm_path = "/noarch/obsr-e2e-p2-marker-2.0-1.noarch.rpm";
        let signature_path = "/repodata/repomd.xml.asc";
        let files = Arc::new(Mutex::new(BTreeMap::from([
            (rpm_path, "first RPM"),
            ("/repodata/repomd.xml", "first repository index"),
            (signature_path, "first index signature"),
            ("/repodata/repomd.xml.key", "project key"),
        ])));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        let app = Router::new()
            .route("/{*path}", any(artifact))
            .with_state(Arc::clone(&files));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::builder().no_proxy().build()?;
        let before = public_rpm_snapshot(&client, &url, name).await?;

        files
            .lock()
            .expect("publication fixture lock")
            .remove(signature_path);
        let deleted = public_rpm_snapshot(&client, &url, name).await;
        assert!(
            deleted.is_err_and(|error| error.to_string().contains("repomd.xml.asc: 404")),
            "removing the detached signature must make the old publication unobtainable"
        );

        {
            let mut files = files.lock().expect("publication fixture lock");
            files.insert(signature_path, "first index signature");
            files.insert(rpm_path, "different RPM at the original URL");
        }
        let after = public_rpm_snapshot(&client, &url, name).await?;
        assert!(
            before
                .unchanged(&after, "failed service")
                .is_err_and(|error| error.to_string().contains("hello.rpm changed")),
            "same URLs and signed metadata must not hide replacement of the RPM bytes"
        );
        server.abort();
        Ok(())
    }

    #[test]
    fn missing_added_or_rewritten_artifacts_are_not_noops() {
        let mut current = Snapshot::default();
        let mut saved = Snapshot::default();
        saved.put("repository", b"r1".as_slice());
        saved.put("rpm", b"same name, old bytes".as_slice());
        current.put("rpm", b"same name, old bytes".as_slice());
        assert!(
            saved.unchanged(&current, "release").is_err(),
            "removed repo"
        );
        current.put("repository", b"r1".as_slice());
        current.put("rpm", b"same name, new bytes".as_slice());
        assert!(
            saved.unchanged(&current, "release").is_err(),
            "in-place replacement"
        );
        current.put("rpm", b"same name, old bytes".as_slice());
        current.put("rpm-new", b"new binary".as_slice());
        assert!(
            saved.unchanged(&current, "release").is_err(),
            "extra binary"
        );
    }

    #[test]
    fn stale_success_cannot_satisfy_rebuild() -> anyhow::Result<()> {
        let xml = r#"<jobhistlist><jobhist package="obsr-e2e-p2-marker" srcmd5="original" bcnt="9" code="succeeded"/></jobhistlist>"#;
        assert!(matching_job(xml, "new", None)?.is_none());
        assert!(matching_job(xml, "original", Some(9))?.is_none());
        assert_eq!(
            matching_job(xml, "original", Some(8))?,
            Some((9, "succeeded".into()))
        );
        Ok(())
    }
}
