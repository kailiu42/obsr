use std::{collections::BTreeMap, env};

use anyhow::{Context as _, Result, ensure};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{ARCH, Api, Evidence, Osc, REPO, Representation, Tools, key};
use crate::checksum::lowercase_hex;

const READ: &str = "obsr_artifact_read";
const WRITE: &str = "obsr_artifact_write";
const PUT: &str = "repository_put";
const DELETE: &str = "repository_delete";
const EMPTY: &str = "\"0\"";
const CHUNK_MAX: usize = 48 * 1024;
const LOCK: &str = include_str!("../../../e2e/fixtures/base/rpms.lock");

fn repository(project: &str) -> String {
    format!("/build/{project}/{REPO}/{ARCH}/_repository")
}

fn binary_list(direct: &Representation) -> Result<roxmltree::Document<'_>> {
    let document = roxmltree::Document::parse(std::str::from_utf8(&direct.bytes)?)?;
    ensure!(
        document.root_element().has_tag_name("binarylist"),
        "public repository response isn't a binary list"
    );
    Ok(document)
}

fn assert_empty(direct: &Representation) -> Result<()> {
    ensure!(
        !binary_list(direct)?
            .root_element()
            .children()
            .any(|node| node.is_element()),
        "disposable repository isn't empty"
    );
    Ok(())
}

/// The public list is the oracle only for the known pristine disposable target.
/// A general :full list need not include every direct upload.
pub(super) fn empty_validator(direct: &Representation) -> Result<Representation> {
    assert_empty(direct)?;
    Ok(Representation {
        mime: "application/json".into(),
        bytes: serde_json::to_vec(&json!({"etag": EMPTY}))?,
    })
}

fn fixture() -> Result<(&'static str, &'static str)> {
    // Use a small locked package already uploaded by e2e seed-base.
    LOCK.lines()
        .find_map(|line| {
            let (nevra, fields) = line.split_once('\t')?;
            let (path, digest) = fields.split_once('\t')?;
            let (arch, file) = path.split_once('/')?;
            (arch == ARCH && nevra.starts_with("hostname-")).then_some((file, digest))
        })
        .context("the RPM base lock is missing the hostname fixture")
}

async fn validator(tools: &Tools<'_>, project: &str, expected: &str) -> Result<()> {
    let reply = tools
        .call(
            READ,
            json!({"action": "repository_uploads", "project": project, "repository": REPO, "arch": ARCH}),
        )
        .await?;
    ensure!(
        reply.pointer("/structuredContent/data") == Some(&json!({"etag": expected})),
        "MCP upload validator differs from the public repository readback"
    );
    Ok(())
}

fn arguments(action: &str, project: &str, file: &str, version: &str) -> Value {
    json!({
        "action": action, "project": project, "repository": REPO, "arch": ARCH,
        "file": file, "if_match": version,
    })
}

async fn upload(
    tools: &Tools<'_>,
    project: &str,
    file: &str,
    rpm: &[u8],
    digest: &str,
) -> Result<()> {
    let mut args = arguments(PUT, project, file, EMPTY);
    args["upload"] = json!({"size": rpm.len(), "sha256": digest});
    let started = tools.call(WRITE, args.clone()).await?;
    let stage = &started["structuredContent"]["data"];
    let id = stage["upload_id"]
        .as_str()
        .context("missing upload handle")?;
    let chunk_max = stage["chunk_max"]
        .as_u64()
        .and_then(|size| usize::try_from(size).ok())
        .filter(|size| (1..=CHUNK_MAX).contains(size))
        .context("invalid repository upload chunk limit")?;
    for (index, chunk) in rpm.chunks(chunk_max).enumerate() {
        let offset = index * chunk_max;
        args["upload"] = json!({
            "id": id, "offset": offset, "data": BASE64_STANDARD.encode(chunk),
            "chunk_sha256": lowercase_hex(&Sha256::digest(chunk)),
        });
        let accepted = tools.call(WRITE, args.clone()).await?;
        ensure!(
            accepted["structuredContent"]["data"]["received"] == offset + chunk.len(),
            "MCP did not acknowledge the uploaded RPM chunk"
        );
    }
    args["upload"] = json!({"id": id, "complete": true});
    tools.call(WRITE, args).await?;
    Ok(())
}

async fn direct_write(
    api: &Api<'_>,
    method: Method,
    path: &str,
    rpm: Option<Vec<u8>>,
) -> Result<()> {
    let mut request = api.builder(method, path, None).await?;
    if let Some(rpm) = rpm {
        request = request
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(rpm);
    }
    let response = request
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("direct repository write failed"))?;
    ensure!(
        response.status() == StatusCode::OK,
        "direct repository write HTTP {}",
        response.status()
    );
    Ok(())
}

async fn present(
    api: &Api<'_>,
    repository: &str,
    path: &str,
    file: &str,
    size: usize,
    digest: &str,
) -> Result<()> {
    let list = api.get(repository).await?;
    let document = binary_list(&list)?;
    let mut entries = document
        .root_element()
        .children()
        .filter(|node| node.is_element());
    ensure!(
        entries.next().is_some_and(|entry| {
            entry.has_tag_name("binary")
                && entry.attribute("filename") == Some(file)
                && entry.attribute("size").and_then(|value| value.parse().ok()) == Some(size)
        }) && entries.next().is_none(),
        "public repository list differs from the expected single RPM"
    );
    let download = api.get(path).await?;
    ensure!(
        download.bytes.len() == size && lowercase_hex(&Sha256::digest(&download.bytes)) == digest,
        "public RPM download differs from the pinned fixture"
    );
    Ok(())
}

async fn absent(api: &Api<'_>, repository: &str, path: &str) -> Result<()> {
    assert_empty(&api.get(repository).await?)?;
    super::assert_absent(api, path).await
}

fn record(evidence: &mut BTreeMap<String, Evidence>, action: &str, result: &Result<()>) {
    if let Some(entry) = evidence.get_mut(&key(WRITE, action)) {
        entry.comparison = if result.is_ok() {
            "matched"
        } else {
            "write_or_readback_failed"
        };
    }
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    [mcp, direct]: [&str; 2],
    _osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let (file, digest) = fixture()?;
    let rpm = if let Ok(base) = env::var("OBSR_MCP_RPM_BASE") {
        let path = format!("{}/{file}", repository(&base));
        let response = api.request(Method::GET, &path, None).await?;
        if response.status() == StatusCode::NOT_FOUND {
            None
        } else {
            Some(
                Api::representation(response)
                    .await
                    .context("read seeded base RPM")?
                    .bytes,
            )
        }
    } else {
        None
    };
    let Some(rpm) = rpm else {
        for action in [PUT, DELETE] {
            if let Some(entry) = evidence.get_mut(&key(WRITE, action)) {
                entry.comparison = "missing_pinned_rpm_fixture";
            }
        }
        return Ok(());
    };
    ensure!(
        lowercase_hex(&Sha256::digest(&rpm)) == digest,
        "seeded base RPM differs from its lock digest"
    );

    let left = repository(mcp);
    let right = repository(direct);
    let left_path = format!("{left}/{file}");
    let right_path = format!("{right}/{file}");
    let size = rpm.len();
    // The public GETs prove the filename and bytes in each pristine twin, so
    // the validator for its single direct upload can be computed independently.
    let mut fingerprint = Sha256::new();
    fingerprint.update(file.as_bytes());
    fingerprint.update([0]);
    fingerprint.update(digest.as_bytes());
    let populated = format!("\"{}\"", lowercase_hex(&fingerprint.finalize()));

    let put = async {
        absent(api, &left, &left_path).await?;
        absent(api, &right, &right_path).await?;
        validator(tools, mcp, EMPTY).await?;
        upload(tools, mcp, file, &rpm, digest).await?;
        direct_write(api, Method::PUT, &right_path, Some(rpm)).await?;
        present(api, &left, &left_path, file, size, digest).await?;
        present(api, &right, &right_path, file, size, digest).await?;
        validator(tools, mcp, &populated).await
    }
    .await;
    record(evidence, PUT, &put);
    put.context("repository put and independent readback")?;

    let delete = async {
        tools
            .call(WRITE, arguments(DELETE, mcp, file, &populated))
            .await?;
        direct_write(api, Method::DELETE, &right_path, None).await?;
        absent(api, &left, &left_path).await?;
        absent(api, &right, &right_path).await?;
        validator(tools, mcp, EMPTY).await
    }
    .await;
    record(evidence, DELETE, &delete);
    delete.context("repository delete and independent readback")
}
