use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use md5::Md5;
use reqwest::{
    Certificate, Client, StatusCode, Url,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue},
    redirect::Policy,
};
use sha2::{Digest as _, Sha256};

use crate::wire::{BeginUploadResponse, ResultFile};

#[path = "../../src/checksum.rs"]
mod checksum;

// Worker protocol v1: Storage HTTP subset / Resumable upload.
const UPLOAD_OFFSET: &str = "upload-offset";
const UPLOAD_CONTENT_TYPE: &str = "application/offset+octet-stream";
const LOG_NAME: &str = "logfile";
const LOG: &[u8] = b"OBSR QA: controlled failed result after capacity withdrawal\n";

pub(super) async fn stage_logfile(begin: &BeginUploadResponse, cap: &str) -> Result<ResultFile> {
    let url = logfile_url(&begin.upload_url)?;
    let chunk_limit = begin.max_chunk_bytes as usize;
    ensure!(chunk_limit != 0, "BeginUpload returned a zero chunk limit");
    ensure!(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() <= begin.expires_at,
        "BeginUpload returned an expired staging location"
    );

    let pem = tokio::fs::read(env::var_os("OBSR_DRAIN_CA").context("OBSR_DRAIN_CA")?).await?;
    let roots = Certificate::from_pem_bundle(&pem).context("parse fixture CA")?;
    ensure!(!roots.is_empty(), "empty fixture CA bundle");
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .tls_certs_only(roots)
        .build()
        .context("configure fixture storage client")?;
    let mut auth =
        HeaderValue::from_str(&format!("Bearer {cap}")).context("invalid capability header")?;
    auth.set_sensitive(true);

    let head = client
        .head(url.clone())
        .header(AUTHORIZATION, auth.clone())
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("HEAD staged logfile")?;
    let mut offset = match head.status() {
        StatusCode::OK => upload_offset(head.headers())?,
        StatusCode::NOT_FOUND => 0,
        status => bail!("HEAD staged logfile returned {status}"),
    };
    ensure!(offset <= LOG.len(), "staged logfile exceeds fixture size");
    drop(head);

    // A failed PATCH fails this probe; never blindly resend a possibly
    // applied chunk. The next probe starts with HEAD again.
    for chunk in LOG[offset..].chunks(chunk_limit) {
        let response = client
            .patch(url.clone())
            .header(AUTHORIZATION, auth.clone())
            .header(CONTENT_TYPE, UPLOAD_CONTENT_TYPE)
            .header(UPLOAD_OFFSET, offset)
            .body(chunk)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("PATCH staged logfile")?;
        ensure!(
            response.status() == StatusCode::NO_CONTENT,
            "PATCH staged logfile returned {}",
            response.status()
        );
        offset += chunk.len();
        ensure!(
            upload_offset(response.headers())? == offset,
            "storage did not acknowledge the staged logfile bytes"
        );
    }

    // CommitResult verifies both lowercase hexadecimal digests against the
    // staged bytes; successful staging alone does not publish a result.
    Ok(ResultFile {
        name: LOG_NAME.into(),
        size: LOG.len() as u64,
        sha256: checksum::lowercase_hex(&Sha256::digest(LOG)),
        md5: checksum::lowercase_hex(&Md5::digest(LOG)),
    })
}

fn logfile_url(raw: &str) -> Result<Url> {
    let domain = env::var("OBSR_DEV_DOMAIN").unwrap_or_else(|_| "obsr.localhost".into());
    let trusted = Url::parse(&format!("https://storage.{domain}:8443"))
        .context("invalid fixture storage origin")?;
    ensure!(
        trusted.port() == Some(8443)
            && trusted.path() == "/"
            && trusted.query().is_none()
            && trusted.fragment().is_none()
            && trusted.username().is_empty()
            && trusted.password().is_none(),
        "invalid fixture storage origin"
    );

    let (scheme, rest) = raw.split_once("://").context("invalid BeginUpload URL")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    ensure!(
        scheme.eq_ignore_ascii_case("https")
            && !authority.is_empty()
            && !authority.contains('@')
            && !raw.contains(['\\', '\r', '\n', '\t']),
        "invalid BeginUpload URL"
    );
    let mut url = Url::parse(raw).context("invalid BeginUpload URL")?;
    ensure!(
        url.origin() == trusted.origin() && url.query().is_none() && url.fragment().is_none(),
        "BeginUpload URL is outside the trusted storage origin or has a query or fragment"
    );
    // The staging path (including any shard prefix) comes from BeginUpload.
    // Append the fixed result name as one segment without resolving a URL.
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("invalid BeginUpload path"))?
        .pop_if_empty()
        .push(LOG_NAME);
    Ok(url)
}

fn upload_offset(headers: &HeaderMap) -> Result<usize> {
    headers
        .get(UPLOAD_OFFSET)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .context("missing or invalid Upload-Offset for staged logfile")
}
