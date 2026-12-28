use std::fs;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use reqwest::{Method, RequestBuilder, Response, StatusCode, header::CONTENT_TYPE};
use roxmltree::Document;

use crate::checksum::lowercase_hex;
use crate::e2e::Run;
use crate::e2e::arch::oracle::upstream;
use crate::token::ERROR_CODE;

const REQUEST: Duration = Duration::from_secs(30);
const SELECTED_STEP_LIMIT: usize = 16;
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const INPUT: &str = "probe.txt";
const DEFINITION: &str = "_service";
const UNKNOWN_PROGRAM: &str = "qa_unlisted_service";
const INACTIVE: &str = r#"<services>
  <service name="qa_unlisted_manual" mode="manual">
    <param name="literal">A &amp; B</param>
  </service>
  <service name="qa_unlisted_disabled" mode="disabled"/>
  <service name="qa_unlisted_buildtime" mode="buildtime"/>
  <service name="qa_unlisted_localonly" mode="localonly"/>
</services>
"#;

#[derive(Clone, Copy)]
enum Target {
    Obsr,
    Upstream,
}

impl Target {
    fn label(self) -> &'static str {
        match self {
            Self::Obsr => "OBSR",
            Self::Upstream => "upstream OBS",
        }
    }

    fn user(self) -> &'static str {
        match self {
            Self::Obsr => "obsr-e2e",
            Self::Upstream => "alice",
        }
    }

    fn request(self, run: &Run, method: Method, path: &str, admin: bool) -> RequestBuilder {
        match self {
            Self::Obsr if admin => run.admin_request(method, path),
            Self::Obsr => run.request(method, path),
            Self::Upstream => {
                upstream(run, if admin { "Admin" } else { self.user() }, method, path)
            }
        }
    }
}

struct Evidence<'a> {
    run: &'a Run,
    lines: Vec<String>,
    failures: usize,
}

impl Evidence<'_> {
    fn record(&mut self, target: Target, action: &str, result: Result<String>) {
        let outcome = match result {
            Ok(detail) => detail,
            Err(error) => {
                self.failures += 1;
                self.run.scrub(&format!("FAILED: {error:#}"))
            }
        };
        self.lines
            .push(format!("{} {action}: {outcome}", target.label()));
    }
}

impl Run {
    /// Check inactive service source writes on both servers and OBSR-specific rejections.
    ///
    /// # Errors
    /// Fails if a source contract or policy check fails, or if cleanup or reporting fails.
    pub(in crate::e2e) async fn p2_policy(&self) -> Result<()> {
        let scope = tempfile::Builder::new()
            .prefix("p2-policy-")
            .tempdir_in(&self.private)?;
        let name = scope
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .context("missing P2 policy fixture name")?;
        let mut evidence = Evidence {
            run: self,
            lines: Vec::new(),
            failures: 0,
        };
        self.p2_policy_target(Target::Obsr, &format!("obsr-e2e:{name}"), &mut evidence)
            .await;
        self.p2_policy_target(
            Target::Upstream,
            &format!("home:alice:obsr-e2e-{name}"),
            &mut evidence,
        )
        .await;
        fs::write(
            self.artifacts.join("p2-policy.txt"),
            evidence.lines.join("\n") + "\n",
        )?;
        ensure!(
            evidence.failures == 0,
            "P2 service HTTP and policy failures ({}); see p2-policy.txt",
            evidence.failures
        );
        Ok(())
    }

    async fn p2_policy_target(&self, target: Target, project: &str, evidence: &mut Evidence<'_>) {
        let root = format!("/source/{project}");
        let meta = format!("{root}/_meta");
        let preflight = async {
            let response = send(
                target.request(self, Method::GET, &meta, true),
                "project preflight",
            )
            .await?;
            ensure!(
                response.status() == StatusCode::NOT_FOUND,
                "refusing to use {project}: preflight returned {}",
                response.status()
            );
            Ok(())
        }
        .await;
        if let Err(error) = preflight {
            evidence.record(target, "fixture preflight", Err(error));
            return;
        }
        let setup = ok(
            target
                .request(self, Method::PUT, &meta, true)
                .header(CONTENT_TYPE, "application/xml")
                .body(format!(
                    r#"<project name="{project}"><title>P2 service HTTP</title><description/>
                       <person userid="{}" role="maintainer"/><publish><disable/></publish></project>"#,
                    target.user()
                )),
            "create P2 policy project",
        )
        .await;
        if let Err(error) = setup {
            evidence.record(target, "fixture setup", Err(error));
        } else {
            let shared = Source {
                run: self,
                target,
                path: format!("{root}/inactive-services"),
            };
            evidence.record(
                target,
                "shared inactive service HTTP",
                shared.inactive(project).await,
            );
            match target {
                Target::Obsr => {
                    let policy = Source {
                        path: format!("{root}/policy-probe"),
                        ..shared
                    };
                    evidence.record(
                        target,
                        "OBSR-only execution policy",
                        policy.rejections(project).await,
                    );
                }
                Target::Upstream => {
                    for (label, package, mode) in [
                        ("omitted mode (default)", "unknown-default", ""),
                        ("trylocal", "unknown-trylocal", r#" mode="trylocal""#),
                    ] {
                        let active = Source {
                            path: format!("{root}/{package}"),
                            ..shared
                        };
                        evidence.record(
                            target,
                            &format!("unknown active program ({label})"),
                            active.upstream_active(project, package, mode).await,
                        );
                    }
                }
            }
        }
        let path = format!("{root}?force=1");
        let cleanup = async {
            let status = send(
                target.request(self, Method::DELETE, &path, true),
                "delete P2 policy fixture",
            )
            .await?
            .status();
            ensure!(
                matches!(status, StatusCode::OK | StatusCode::NOT_FOUND),
                "delete P2 policy fixture: HTTP {status}"
            );
            Ok("removed disposable project".to_owned())
        }
        .await;
        evidence.record(target, "fixture cleanup", cleanup);
    }
}

struct Source<'a> {
    run: &'a Run,
    target: Target,
    path: String,
}

impl Source<'_> {
    fn request(&self, method: Method, suffix: &str) -> RequestBuilder {
        self.target
            .request(self.run, method, &format!("{}{suffix}", self.path), false)
    }

    async fn create(&self, project: &str, package: &str) -> Result<()> {
        ok(
            self.xml_put(
                "/_meta",
                format!(r#"<package name="{package}" project="{project}"><title/><description/></package>"#),
            ),
            "create P2 policy package",
        )
        .await?;
        Ok(())
    }

    fn xml_put(&self, suffix: &str, body: impl Into<reqwest::Body>) -> RequestBuilder {
        self.request(Method::PUT, suffix)
            .header(CONTENT_TYPE, "application/xml")
            .body(body)
    }

    fn input_put(&self, suffix: &str, body: impl Into<reqwest::Body>) -> RequestBuilder {
        self.request(Method::PUT, suffix)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(body)
    }

    async fn text(&self, suffix: &str, action: &str) -> Result<String> {
        Ok(ok(self.request(Method::GET, suffix), action)
            .await?
            .text()
            .await?)
    }

    async fn snapshot(&self) -> Result<Snapshot> {
        Ok(Snapshot {
            head: self.text("", "read source HEAD").await?,
            history: self.text("/_history", "read source history").await?,
        })
    }

    async fn pinned_tree(&self, rev: u64, definition: &[u8], input: &[u8]) -> Result<()> {
        for (file, expected) in [(DEFINITION, definition), (INPUT, input)] {
            let actual = ok(
                self.request(Method::GET, &format!("/{file}?rev={rev}")),
                "read committed file at revision",
            )
            .await?
            .bytes()
            .await?;
            ensure!(
                actual.as_ref() == expected,
                "revision {rev} changed {file} bytes"
            );
        }
        Ok(())
    }

    async fn inactive(&self, project: &str) -> Result<String> {
        const DIRECT_INPUT: &[u8] = b"direct input\r\n\xff\n";

        self.create(project, "inactive-services").await?;
        ok(
            self.input_put("/probe.txt", DIRECT_INPUT),
            "commit inactive service input by PUT",
        )
        .await?;
        let input_head = self.text("", "read HEAD after input PUT").await?;
        let input_rev = revision(&input_head)?;
        ok(
            self.xml_put("/_service", INACTIVE),
            "commit inactive service definition by PUT",
        )
        .await?;
        let direct = self.snapshot().await?;
        let direct_rev = revision(&direct.head)?;
        ensure!(
            input_rev.checked_add(1) == Some(direct_rev),
            "direct PUT did not advance HEAD by one revision"
        );
        self.pinned_tree(direct_rev, INACTIVE.as_bytes(), DIRECT_INPUT)
            .await?;
        self.no_generation("after direct PUT").await?;

        // A run-specific blob makes the missing negotiation meaningful even if
        // the backend retains unreferenced content across runs.
        let staged_definition = format!("{INACTIVE}<!-- fixture {project} -->\n");
        let staged_input = format!("staged input for {project}\r\n");
        let staged_rev = self
            .stage_and_commit(&direct, &staged_definition, &staged_input)
            .await?;
        ensure!(
            direct_rev.checked_add(1) == Some(staged_rev),
            "commitfilelist retry did not commit exactly one new revision"
        );
        let staged = self.snapshot().await?;
        ensure!(
            revision(&staged.head)? == staged_rev,
            "commitfilelist revision is not HEAD"
        );
        self.pinned_tree(
            staged_rev,
            staged_definition.as_bytes(),
            staged_input.as_bytes(),
        )
        .await?;
        self.pinned_tree(direct_rev, INACTIVE.as_bytes(), DIRECT_INPUT)
            .await?;
        let expanded = self.no_generation("after commitfilelist retry").await?;

        rejected(
            self.request(Method::POST, "?cmd=runservice"),
            "runservice without active server steps",
            StatusCode::NOT_FOUND,
            "not_found",
            "no source service defined!",
        )
        .await?;
        ok(
            self.request(Method::POST, "?cmd=waitservice"),
            "wait for inactive services",
        )
        .await?;
        staged.unchanged(self.snapshot().await?, "inactive runservice")?;
        ensure!(
            self.no_generation("after inactive runservice").await? == expanded,
            "inactive runservice changed the expanded source"
        );
        Ok(format!(
            "PUT rev {direct_rev} and commitfilelist rev {staged_rev} preserved pinned bytes; \
             missing negotiation and staging preserved HEAD/history; runservice 404 not_found, \
             no revision or generated files"
        ))
    }

    async fn stage_and_commit(
        &self,
        direct: &Snapshot,
        staged_definition: &str,
        staged_input: &str,
    ) -> Result<u64> {
        let definition_md5 = lowercase_hex(&Md5::digest(staged_definition.as_bytes()));
        let input_md5 = lowercase_hex(&Md5::digest(staged_input.as_bytes()));
        let file_list = format!(
            r#"<directory><entry name="{DEFINITION}" md5="{definition_md5}"/><entry name="{INPUT}" md5="{input_md5}"/></directory>"#
        );
        let commit = |body: String| {
            self.request(Method::POST, "?cmd=commitfilelist")
                .header(CONTENT_TYPE, "application/xml")
                .body(body)
        };
        let body = ok(
            commit(file_list.clone()),
            "negotiate missing commitfilelist blobs",
        )
        .await?
        .text()
        .await?;
        expect_missing(&body, &definition_md5, &input_md5)?;
        direct.unchanged(self.snapshot().await?, "missing negotiation")?;

        ok(
            self.xml_put("/_service?rev=repository", staged_definition.to_owned()),
            "stage inactive service XML for commitfilelist",
        )
        .await?;
        ok(
            self.input_put("/probe.txt?rev=repository", staged_input.to_owned()),
            "stage inactive service input for commitfilelist",
        )
        .await?;
        direct.unchanged(self.snapshot().await?, "staging blobs")?;

        let body = ok(commit(file_list), "retry complete commitfilelist")
            .await?
            .text()
            .await?;
        revision(&body)
    }

    async fn no_generation(&self, action: &str) -> Result<String> {
        let body = self
            .text("?expand=1", "read service-expanded source")
            .await?;
        let listing = Document::parse(&body).context("invalid service-expanded directory XML")?;
        let root = listing.root_element();
        ensure!(
            root.has_tag_name("directory") && root.attribute("error").is_none(),
            "{action}: invalid expanded directory"
        );
        let mut names = root
            .children()
            .filter(|node| node.is_element())
            .map(|entry| {
                entry
                    .attribute("name")
                    .filter(|_| entry.has_tag_name("entry"))
            });
        let first = names.next().flatten();
        let second = names.next().flatten();
        ensure!(
            matches!(
                (first, second),
                (Some(DEFINITION), Some(INPUT)) | (Some(INPUT), Some(DEFINITION))
            ) && names.next().is_none(),
            "{action}: expanded source contains a service result or unexpected entries"
        );
        Ok(body)
    }

    async fn upstream_active(&self, project: &str, package: &str, mode: &str) -> Result<String> {
        const PROBE: &str = "upstream active service probe\n";
        self.create(project, package).await?;
        ok(
            self.input_put("/probe.txt", PROBE),
            "commit upstream active service input",
        )
        .await?;
        let before = self.snapshot().await?;
        let before_rev = revision(&before.head)?;
        let definition =
            format!(r#"<services><service name="{UNKNOWN_PROGRAM}"{mode}/></services>"#);
        let status = send(
            self.xml_put("/_service", definition.clone()),
            "submit unknown active program upstream",
        )
        .await?
        .status();
        let after = self
            .snapshot()
            .await
            .with_context(|| format!("PUT HTTP {status}; initial HEAD rev {before_rev}"))?;
        let after_rev = revision(&after.head)?;
        let history_changed = before.history != after.history;
        let submission = format!(
            "PUT HTTP {}; HEAD rev {before_rev} -> {after_rev}; history changed: {history_changed}",
            status.as_u16()
        );
        // Upstream validates name syntax on PUT, but checks for the installed
        // program in bs_service after the new source revision is committed.
        ensure!(
            status == StatusCode::OK
                && before_rev.checked_add(1) == Some(after_rev)
                && history_changed,
            "{submission}; expected upstream to commit before checking program availability"
        );
        let result = self
            .upstream_failed_service(&after, after_rev)
            .await
            .with_context(|| submission.clone())?;
        self.pinned_tree(after_rev, definition.as_bytes(), PROBE.as_bytes())
            .await
            .with_context(|| format!("{submission}; {result}"))?;
        Ok(format!("{submission}; {result}; committed bytes preserved"))
    }

    async fn upstream_failed_service(&self, committed: &Snapshot, rev: u64) -> Result<String> {
        let status = send(
            self.request(Method::POST, "?cmd=waitservice"),
            "wait for upstream active service",
        )
        .await?
        .status();
        let settled = self
            .snapshot()
            .await
            .with_context(|| format!("waitservice HTTP {status}"))?;
        let xml =
            Document::parse(&settled.head).context("invalid upstream service directory XML")?;
        let service = xml
            .root_element()
            .children()
            .find(|node| node.has_tag_name("serviceinfo"))
            .and_then(|node| node.attribute("code"));
        let result = format!(
            "waitservice HTTP {}; serviceinfo {}",
            status.as_u16(),
            service.unwrap_or("absent")
        );
        // The recorded service-failure probe uses 400 plus serviceinfo=failed.
        // An unavailable executable need not produce the same diagnostic text.
        ensure!(
            status == StatusCode::BAD_REQUEST && service == Some("failed"),
            "{result}; expected a recorded upstream service failure"
        );
        ensure!(
            revision(&settled.head)? == rev && settled.history == committed.history,
            "{result}; upstream service failure changed committed revision or history"
        );
        Ok(result)
    }

    async fn rejections(&self, project: &str) -> Result<String> {
        self.create(project, "policy-probe").await?;
        ok(
            self.input_put("/probe.txt", "abc"),
            "commit P2 policy input",
        )
        .await?;

        // A normal commit can carry this many known but unselected steps. The
        // execution quota, unlike the XML size bound, counts only selected steps.
        ok(
            self.xml_put("/_service", verification_plan(r#" mode="disabled""#)),
            "commit unselected verification plan",
        )
        .await?;
        let before = self.snapshot().await?;

        for name in [UNKNOWN_PROGRAM, "obs_scm", "tar_scm", "obs_scm_bridge"] {
            for (label, mode) in [("default", ""), ("trylocal", r#" mode="trylocal""#)] {
                let action = format!("commit {name} in {label} mode");
                rejected(
                    self.xml_put(
                        "/_service",
                        format!(r#"<services><service name="{name}"{mode}/></services>"#),
                    ),
                    &action,
                    StatusCode::BAD_REQUEST,
                    "unsupported",
                    "Unsupported source service program",
                )
                .await?;
                before.unchanged(self.snapshot().await?, &action)?;
            }
        }

        let selected = verification_plan("");
        ok(
            self.xml_put("/_service?rev=repository", selected.clone()),
            "store valid over-quota definition without committing it",
        )
        .await?;
        rejected(
            self.xml_put("/_service", selected),
            "commit over-quota verification plan",
            StatusCode::BAD_REQUEST,
            "validation_failed",
            "Invalid source service definition",
        )
        .await?;
        before.unchanged(self.snapshot().await?, "over-quota plan refusal")?;
        Ok(
            "omitted mode (default) and trylocal rejected with 400 unsupported; \
             selected quota rejected with 400 validation_failed; HEAD/history unchanged"
                .to_owned(),
        )
    }
}

struct Snapshot {
    head: String,
    history: String,
}

impl Snapshot {
    fn unchanged(&self, current: Self, action: &str) -> Result<()> {
        ensure!(current.head == self.head, "{action} changed HEAD");
        ensure!(current.history == self.history, "{action} changed history");
        Ok(())
    }
}

fn revision(body: &str) -> Result<u64> {
    let xml = Document::parse(body).context("invalid source directory XML")?;
    let root = xml.root_element();
    ensure!(
        root.has_tag_name("directory") && root.attribute("error").is_none(),
        "expected a committed source directory"
    );
    root.attribute("rev")
        .context("source directory is missing its revision")?
        .parse()
        .context("source directory revision is not numeric")
}

fn expect_missing(body: &str, definition_md5: &str, input_md5: &str) -> Result<()> {
    let xml = Document::parse(body).context("invalid commitfilelist missing XML")?;
    let root = xml.root_element();
    ensure!(
        root.has_tag_name("directory") && root.attribute("error") == Some("missing"),
        "commitfilelist did not request missing blobs"
    );
    let entries = || root.children().filter(|node| node.is_element());
    ensure!(
        entries().count() == 2,
        "commitfilelist did not request exactly two missing blobs"
    );
    for (file, md5) in [(DEFINITION, definition_md5), (INPUT, input_md5)] {
        ensure!(
            entries().any(|entry| entry.has_tag_name("entry")
                && entry.attribute("name") == Some(file)
                && entry.attribute("md5") == Some(md5)),
            "commitfilelist did not request the expected blob for {file}"
        );
    }
    Ok(())
}

fn verification_plan(mode: &str) -> String {
    let step = format!(
        r#"<service name="verify_file"{mode}>
  <param name="file">probe.txt</param>
  <param name="verifier">sha256</param>
  <param name="checksum">{SHA256_ABC}</param>
</service>"#
    );
    format!(
        "<services>{}</services>",
        step.repeat(SELECTED_STEP_LIMIT + 1)
    )
}

async fn send(request: RequestBuilder, action: &str) -> Result<Response> {
    request
        .timeout(REQUEST)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| action.to_owned())
}

async fn ok(request: RequestBuilder, action: &str) -> Result<Response> {
    let response = send(request, action).await?;
    ensure!(
        response.status() == StatusCode::OK,
        "{action}: expected HTTP 200, got {}",
        response.status()
    );
    Ok(response)
}

async fn rejected(
    request: RequestBuilder,
    action: &str,
    status: StatusCode,
    code: &str,
    summary: &str,
) -> Result<()> {
    let response = send(request, action).await?;
    ensure!(
        response.status() == status,
        "{action}: expected HTTP {status}, got {}",
        response.status()
    );
    ensure!(
        response
            .headers()
            .get(ERROR_CODE)
            .and_then(|v| v.to_str().ok())
            == Some(code),
        "{action}: expected {code} error header"
    );
    let body = response.text().await?;
    let document =
        Document::parse(&body).with_context(|| format!("{action}: invalid status XML"))?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("status") && root.attribute("code") == Some(code),
        "{action}: expected {code} XML status"
    );
    ensure!(
        root.children()
            .find(|node| node.has_tag_name("summary"))
            .and_then(|node| node.text())
            == Some(summary),
        "{action}: expected summary {summary:?}"
    );
    Ok(())
}
