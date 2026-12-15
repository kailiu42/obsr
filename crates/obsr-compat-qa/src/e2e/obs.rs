use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use reqwest::{Certificate, Client, Method, RequestBuilder, StatusCode, Url, redirect, retry};
use tokio::process::Command;

use super::Run;
use crate::http;

pub(super) fn client(ca: Option<&Path>) -> Result<Client> {
    let mut client = Client::builder()
        .no_proxy()
        .retry(retry::never())
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(300));
    if let Some(path) = ca {
        client = client.tls_certs_merge(Certificate::from_pem_bundle(&fs::read(path)?)?);
    }
    Ok(client.build()?)
}

pub(super) async fn get(request: RequestBuilder, path: &str) -> Result<String> {
    let response = request.send().await?;
    ensure!(
        response.status().is_success(),
        "GET {path}: {}",
        response.status()
    );
    Ok(response.text().await?)
}

pub(super) async fn set_download_url(request: RequestBuilder, download_url: &Url) -> Result<()> {
    // The chart exposes the gateway but the instance setting lives in OBS.
    // PUT only this setting; replay must still discover it through GET.
    let root = download_url
        .as_str()
        .trim_end_matches('/')
        .replace('&', "&amp;");
    let status = request
        .header("Content-Type", "application/xml")
        .body(format!(
            "<configuration><download_url>{root}</download_url></configuration>"
        ))
        .send()
        .await?
        .status();
    ensure!(status.is_success(), "setting download_url: {status}");
    Ok(())
}

impl Run {
    pub(super) async fn refresh(&mut self) -> Result<()> {
        let now = Instant::now();
        if now < self.refresh_at {
            return Ok(());
        }
        let response =
            http::exchange_token(&self.client, &self.token_url, "obsr-ci", &self.secret).await?;
        ensure!(
            !response.access_token.is_empty()
                && response.access_token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid access token"
        );
        self.token = response.access_token;
        let lifetime = Duration::from_secs(response.expires_in.unwrap_or(60));
        self.refresh_at = now.checked_add(lifetime / 2).unwrap_or(now);
        self.write_configs()
    }

    pub(super) fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.api))
            .bearer_auth(&self.token)
    }

    pub(super) fn admin_request(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.api))
            .bearer_auth(&self.admin_token)
    }

    pub(super) async fn get(&self, path: &str) -> Result<String> {
        get(self.request(Method::GET, path), path).await
    }

    pub(super) async fn reset_projects(&self, projects: &[&str]) -> Result<()> {
        set_download_url(
            self.admin_request(Method::PUT, "/configuration"),
            &self.download_url,
        )
        .await?;
        for project in projects {
            let status = self
                .admin_request(Method::DELETE, &format!("/source/{project}?force=1"))
                .send()
                .await?
                .status();
            ensure!(
                status.is_success() || status == StatusCode::NOT_FOUND,
                "deleting {project}: {status}"
            );
        }
        Ok(())
    }

    pub(super) async fn replay(&self) -> Result<()> {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env("OBSR_COMPAT_OBSR_URL", &self.api)
            .arg("--root")
            .arg(&self.root)
            .arg("--report-dir")
            .arg(self.private.join("replay"))
            .args([
                "replay",
                "--target",
                "obsr-kind",
                "--suite",
                "smoke",
                "--recordings",
            ])
            .arg(self.root.join("recordings/upstream"));
        if let Some(ca) = &self.ca {
            cmd.env("SSL_CERT_FILE", ca);
        }
        self.exec(&mut cmd).await?;
        Ok(())
    }

    pub(super) async fn diagnose(&self, project: &str, packages: &[&str]) -> Result<()> {
        let mut diagnostics = String::new();
        if !self.token.is_empty() {
            let build = format!("/build/{project}/standard/x86_64");
            let mut paths = vec![format!("/build/{project}/_result")];
            for package in packages {
                paths.extend([
                    format!("{build}/_jobhistory?package={package}"),
                    format!("{build}/{package}/_log?nostream=1"),
                    format!("/source/{project}/{package}"),
                ]);
            }
            for path in paths {
                let result = self
                    .get(&path)
                    .await
                    .unwrap_or_else(|error| error.to_string());
                diagnostics.push_str(&format!("{path}: {}\n", self.scrub(&result)));
            }
        }
        fs::write(self.artifacts.join("diagnostics.log"), diagnostics)?;
        Ok(())
    }
}
