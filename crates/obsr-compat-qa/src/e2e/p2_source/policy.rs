use std::time::Duration;

use anyhow::{Context, Result, ensure};
use reqwest::{Method, RequestBuilder, Response, StatusCode, header::CONTENT_TYPE};
use roxmltree::Document;

use crate::e2e::Run;
use crate::token::ERROR_CODE;

const REQUEST: Duration = Duration::from_secs(30);
const PACKAGE: &str = "policy-probe";
const SELECTED_STEP_LIMIT: usize = 16;
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

impl Run {
    /// Check public rejections of unsupported programs and plans over the execution step limit.
    ///
    /// # Errors
    /// Fails if a refusal is missing, committed source changes, or fixture cleanup fails.
    pub(in crate::e2e) async fn p2_policy(&self) -> Result<()> {
        let scope = tempfile::Builder::new()
            .prefix("p2-policy-")
            .tempdir_in(&self.private)?;
        let name = scope
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .context("missing P2 policy fixture name")?;
        let project = format!("obsr-e2e:{name}");
        let root = format!("/source/{project}");
        let meta = format!("{root}/_meta");
        let status = send(self.admin_request(Method::GET, &meta), &meta)
            .await?
            .status();
        ensure!(
            status == StatusCode::NOT_FOUND,
            "refusing to use {project}: preflight returned {status}"
        );

        let checks = self.p2_policy_checks(&project, &root, &meta).await;
        let path = format!("{root}?force=1");
        let cleanup = async {
            let status = send(self.admin_request(Method::DELETE, &path), &path)
                .await?
                .status();
            ensure!(
                matches!(status, StatusCode::OK | StatusCode::NOT_FOUND),
                "delete P2 policy fixture: HTTP {status}"
            );
            Ok(())
        }
        .await;
        match (checks, cleanup) {
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("P2 policy cleanup also failed: {cleanup:#}")))
            }
            (Ok(()), result) | (result, Ok(())) => result,
        }
    }

    async fn p2_policy_checks(&self, project: &str, root: &str, meta: &str) -> Result<()> {
        ok(
            self.admin_request(Method::PUT, meta)
                .header(CONTENT_TYPE, "application/xml")
                .body(format!(
                    r#"<project name="{project}"><title>P2 service policy</title><description/>
                       <person userid="obsr-e2e" role="maintainer"/></project>"#
                )),
            "create P2 policy project",
        )
        .await?;
        let source = format!("{root}/{PACKAGE}");
        ok(
            self.policy_definition(
                &format!("{source}/_meta"),
                format!(r#"<package name="{PACKAGE}" project="{project}"><title/><description/></package>"#),
            ),
            "create P2 policy package",
        )
        .await?;
        ok(
            self.request(Method::PUT, &format!("{source}/probe.txt"))
                .header(CONTENT_TYPE, "application/octet-stream")
                .body("abc"),
            "commit P2 policy input",
        )
        .await?;

        // A normal commit can carry this many known but unselected steps. The
        // execution quota, unlike the XML size bound, counts only selected steps.
        let definition = format!("{source}/_service");
        ok(
            self.policy_definition(&definition, verification_plan(r#" mode="disabled""#)),
            "commit unselected verification plan",
        )
        .await?;
        let history = format!("{source}/_history");
        let head_before = ok(
            self.request(Method::GET, &source),
            "read policy fixture HEAD",
        )
        .await?
        .text()
        .await?;
        let history_before = ok(
            self.request(Method::GET, &history),
            "read policy fixture history",
        )
        .await?
        .text()
        .await?;

        for name in [
            "qa_unlisted_service",
            "obs_scm",
            "tar_scm",
            "obs_scm_bridge",
        ] {
            rejected(
                self.policy_definition(
                    &definition,
                    format!(r#"<services><service name="{name}"/></services>"#),
                ),
                name,
                "unsupported",
                "Unsupported source service program",
            )
            .await?;
        }

        let selected = verification_plan("");
        ok(
            self.policy_definition(&format!("{definition}?rev=repository"), selected.clone()),
            "store valid over-quota definition without committing it",
        )
        .await?;
        rejected(
            self.policy_definition(&definition, selected),
            "commit over-quota verification plan",
            "validation_failed",
            "Invalid source service definition",
        )
        .await?;

        for (path, original, view) in [
            (&source, head_before, "HEAD"),
            (&history, history_before, "history"),
        ] {
            let current = ok(self.request(Method::GET, path), view)
                .await?
                .text()
                .await?;
            ensure!(current == original, "refused service plan changed {view}");
        }
        Ok(())
    }

    fn policy_definition(&self, path: &str, xml: String) -> RequestBuilder {
        self.request(Method::PUT, path)
            .header(CONTENT_TYPE, "application/xml")
            .body(xml)
    }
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

async fn rejected(request: RequestBuilder, action: &str, code: &str, summary: &str) -> Result<()> {
    let response = send(request, action).await?;
    ensure!(
        response.status() == StatusCode::BAD_REQUEST,
        "{action}: expected HTTP 400, got {}",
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
