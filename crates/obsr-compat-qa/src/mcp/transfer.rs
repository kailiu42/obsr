use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{
    client::Client,
    handoff::{
        Session, api_request, field, fixture_project, invalid_arguments, read_rejected, rejected,
    },
};

const PACKAGE: &str = "transfer-fixture";
const FILE: &str = "fixture.bin";
const PAGE_FILE: &str = "synthetic paging fixture\n";
const SOURCE_READ: &str = "obsr_source_read";
const SOURCE_WRITE: &str = "obsr_source_write";
const UPLOAD: &str = "upload_source_blob";
const CHUNK_MAX: usize = 48 * 1024;
const UPLOAD_MAX: usize = 32 * 1024 * 1024;

struct Fixture<'a> {
    owner: Session<'a>,
    project: &'a str,
}

impl Fixture<'_> {
    async fn create(&self) -> Result<()> {
        self.owner.create_project(self.project).await?;
        if let Err(error) = self.owner.create_package(self.project, PACKAGE).await {
            self.owner.delete_project(self.project).await?;
            return Err(error);
        }
        Ok(())
    }

    fn file(&self) -> Value {
        json!({"project": self.project, "package": PACKAGE, "file": FILE})
    }

    fn stage(&self, upload: Value) -> Value {
        let mut args = self.file();
        args["upload"] = upload;
        args
    }

    async fn start(&self, content: &[u8]) -> Result<Value> {
        let opened = self
            .owner
            .ok(
                SOURCE_WRITE,
                UPLOAD,
                self.stage(json!({"size": content.len(), "sha256": digest(content)})),
            )
            .await?;
        let data = &opened["data"];
        ensure!(
            data["received"] == 0
                && data["chunk_max"] == CHUNK_MAX
                && field(data, "expires_at").is_ok()
                && field(data, "upload_id").is_ok(),
            "upload start did not advertise the expected session and limits",
        );
        Ok(opened)
    }

    async fn upload(&self, trusted: &Trusted<'_>, bytes: &[u8]) -> Result<()> {
        let oversized = self
            .owner
            .call(
                SOURCE_WRITE,
                UPLOAD,
                self.stage(json!({"size": UPLOAD_MAX + 1, "sha256": digest(bytes)})),
            )
            .await?;
        invalid_arguments(&oversized)?;
        self.reject_bad_aggregate_digest().await?;
        let opened = self.start(bytes).await?;
        let id = field(&opened["data"], "upload_id")?;
        let (first, last) = bytes.split_at(CHUNK_MAX);
        let tail = self.stage(chunk(id, CHUNK_MAX, last));
        let out_of_order = self.owner.call(SOURCE_WRITE, UPLOAD, tail.clone()).await?;
        rejected(&out_of_order, "upload_out_of_order")?;
        ensure!(
            out_of_order.body["result"]["structuredContent"]["data"]["received"] == 0,
            "out-of-order chunk advanced upload position",
        );
        let mut bad_digest = chunk(id, 0, first);
        bad_digest["chunk_sha256"] = json!(digest(last));
        rejected(
            &self
                .owner
                .call(SOURCE_WRITE, UPLOAD, self.stage(bad_digest))
                .await?,
            "upload_content_mismatch",
        )?;
        let head = self.stage(chunk(id, 0, first));
        let stored = self.owner.ok(SOURCE_WRITE, UPLOAD, head.clone()).await?;
        ensure!(
            stored["data"]["received"] == CHUNK_MAX,
            "first chunk stored at the wrong offset"
        );
        let complete = self.stage(json!({"id": id, "complete": true}));
        let incomplete = self
            .owner
            .call(SOURCE_WRITE, UPLOAD, complete.clone())
            .await?;
        rejected(&incomplete, "upload_incomplete")?;
        ensure!(
            incomplete.body["result"]["structuredContent"]["data"]["received"] == CHUNK_MAX,
            "incomplete session lost accepted bytes",
        );
        // Resume via a fresh request using the original session ID and last acknowledged offset.
        let resumed = self.owner.ok(SOURCE_WRITE, UPLOAD, head).await?;
        ensure!(
            resumed["data"]["received"] == CHUNK_MAX,
            "identical chunk was not idempotent"
        );
        let different = self.stage(chunk(id, 0, last));
        rejected(
            &self.owner.call(SOURCE_WRITE, UPLOAD, different).await?,
            "upload_chunk_mismatch",
        )?;
        let overflow = self.stage(chunk(id, CHUNK_MAX, &first[..last.len() + 1]));
        rejected(
            &self.owner.call(SOURCE_WRITE, UPLOAD, overflow).await?,
            "upload_chunk_mismatch",
        )?;
        let stored = self.owner.ok(SOURCE_WRITE, UPLOAD, tail).await?;
        ensure!(
            stored["data"]["received"] == bytes.len(),
            "resumed upload received wrong byte count"
        );
        let finished = self.owner.ok(SOURCE_WRITE, UPLOAD, complete).await?;
        let result = &finished["data"];
        ensure!(
            result["sha256"] == digest(bytes) && result["size"] == bytes.len(),
            "upload completion returned different content metadata",
        );
        let mut files = Vec::with_capacity(101);
        let page_digest = crate::checksum::lowercase_hex(&md5::Md5::digest(PAGE_FILE));
        for name in file_names() {
            let md5 = if name == FILE {
                field(result, "md5")?
            } else {
                // Source blobs are keyed by both digest and filename. Seed the paging entries
                // through the public API without committing until the entire tree is ready.
                let path = format!("{PACKAGE}/{name}?rev=repository");
                trusted.put(self.project, &path, PAGE_FILE).await?;
                &page_digest
            };
            files.push(json!({"name": name, "md5": md5}));
        }
        self.owner
            .ok(
                SOURCE_WRITE,
                "commit_sources",
                json!({
                    "project": self.project,
                    "package": PACKAGE,
                    "if_match": "0",
                    "body": json!({"upsert": files, "delete": []}).to_string(),
                }),
            )
            .await?;
        Ok(())
    }

    async fn reject_bad_aggregate_digest(&self) -> Result<()> {
        let advertised = b"missing";
        let supplied = b"fixture";
        let opened = self.start(advertised).await?;
        let id = field(&opened["data"], "upload_id")?;
        let accepted = self
            .owner
            .ok(SOURCE_WRITE, UPLOAD, self.stage(chunk(id, 0, supplied)))
            .await?;
        ensure!(
            accepted["data"]["received"] == supplied.len(),
            "valid chunk digest was rejected"
        );
        let completed = self
            .owner
            .call(
                SOURCE_WRITE,
                UPLOAD,
                self.stage(json!({"id": id, "complete": true})),
            )
            .await?;
        rejected(&completed, "upload_content_mismatch")
    }

    async fn download(&self, bytes: &[u8]) -> Result<()> {
        let args = self.file();
        let meta = self.owner.ok(SOURCE_READ, "get_file", args.clone()).await?;
        let data = &meta["data"];
        let id = field(data, "id")?;
        let etag = field(data, "etag")?;
        ensure!(
            data["size"] == bytes.len()
                && data["range_supported"] == true
                && data.get("base64").is_none(),
            "download metadata did not match the uploaded file",
        );
        let args = |offset, length| download_args(args.clone(), id, offset, length);
        for (offset, expected) in [(0, &bytes[..CHUNK_MAX]), (CHUNK_MAX, &bytes[CHUNK_MAX..])] {
            let receipt = self
                .owner
                .ok(SOURCE_READ, "get_file", args(offset, CHUNK_MAX))
                .await?;
            let data = &receipt["data"];
            let end = offset + expected.len();
            let last = end == bytes.len();
            ensure!(
                receipt["revision"] == etag
                    && receipt["truncated"] == !last
                    && data["byte_offset"] == offset
                    && data["total_known"] == true
                    && data["total_bytes"] == bytes.len()
                    && if last {
                        data["next_offset"].is_null()
                    } else {
                        data["next_offset"] == end
                    },
                "download chunk range or continuation did not match its snapshot",
            );
            ensure!(
                data["base64"] == STANDARD.encode(expected),
                "download chunk bytes differ"
            );
        }
        let past_end = self
            .owner
            .call(SOURCE_READ, "get_file", args(bytes.len(), 1))
            .await?;
        read_rejected(
            &past_end,
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range_not_satisfiable",
        )?;
        let oversized = self
            .owner
            .call(SOURCE_READ, "get_file", args(0, CHUNK_MAX + 1))
            .await?;
        invalid_arguments(&oversized)
    }

    async fn pages(&self) -> Result<()> {
        let args = json!({"project": self.project, "package": PACKAGE});
        let names = file_names().collect::<Vec<_>>();
        for (size, limit) in [(25, None), (100, Some(100))] {
            let mut query = args.clone();
            if let Some(limit) = limit {
                query["page_limit"] = json!(limit);
            }
            let first = self
                .owner
                .ok(SOURCE_READ, "list_files", query.clone())
                .await?;
            check_file_page(&first, &names[..size])?;
            ensure!(
                first["truncated"] == true,
                "nonterminal file page was not marked truncated"
            );
            query["cursor"] = json!(field(&first, "next_cursor")?);
            let second = self.owner.ok(SOURCE_READ, "list_files", query).await?;
            let stop = (2 * size).min(names.len());
            check_file_page(&second, &names[size..stop])?;
            ensure!(
                second["next_cursor"].is_string() == (stop < names.len()),
                "file pagination continued past its final item or ended early",
            );
        }
        let mut invalid = args;
        invalid["page_limit"] = json!(101);
        let reply = self.owner.call(SOURCE_READ, "list_files", invalid).await?;
        read_rejected(&reply, StatusCode::BAD_REQUEST, "invalid_arguments")
    }

    async fn utf8(&self, trusted: &Trusted<'_>) -> Result<()> {
        const SOFT: usize = 16 * 1024;
        const HARD: usize = 64 * 1024;
        let mut body = "#".repeat(SOFT - 1);
        body.push('界');
        body.extend(std::iter::repeat_n('#', HARD - 1 - body.len()));
        body.push_str("界 tail\n");
        trusted.put(self.project, "_config", &body).await?;
        for (cut, limit) in [(SOFT, None), (HARD, Some(HARD))] {
            let mut args = json!({"project": self.project});
            if let Some(limit) = limit {
                args["page_limit"] = json!(limit);
            }
            let page = self
                .owner
                .ok("obsr_meta_read", "get_prjconf", args.clone())
                .await?;
            ensure!(
                page["data"]["text"] == body[..cut - 1]
                    && page["data"]["byte_offset"] == 0
                    && page["data"]["total_bytes"] == body.len()
                    && page["data"]["total_known"] == true
                    && page["truncated"] == true,
                "text truncation did not stop before the UTF-8 boundary",
            );
            args["cursor"] = json!(field(&page, "next_cursor")?);
            let next = self.owner.ok("obsr_meta_read", "get_prjconf", args).await?;
            ensure!(
                next["data"]["byte_offset"] == cut - 1
                    && field(&next["data"], "text")?.starts_with('界'),
                "text continuation skipped or split a character",
            );
        }
        Ok(())
    }

    async fn changed_etag(&self, trusted: &Trusted<'_>) -> Result<()> {
        const BEFORE: &str = r#"<services><service name="set_version"><param name="version">first</param></service></services>"#;
        const AFTER: &str = r#"<services><service name="set_version"><param name="version">other</param></service></services>"#;
        let args = json!({"project": self.project, "package": "_project", "file": "_service"});
        trusted
            .put(self.project, "_project/_service", BEFORE)
            .await?;
        let meta = self.owner.ok(SOURCE_READ, "get_file", args.clone()).await?;
        let old_id = field(&meta["data"], "id")?;
        let old_etag = field(&meta["data"], "etag")?;
        let first = self
            .owner
            .ok(
                SOURCE_READ,
                "get_file",
                download_args(args.clone(), old_id, 0, 16),
            )
            .await?;
        ensure!(
            first["data"]["base64"] == STANDARD.encode(&BEFORE.as_bytes()[..16]),
            "initial mutable chunk mismatch"
        );
        let offset = first["data"]["next_offset"]
            .as_u64()
            .context("missing next download offset")?;
        let offset = usize::try_from(offset)?;
        trusted
            .put(self.project, "_project/_service", AFTER)
            .await?;
        let stale = self
            .owner
            .call(
                SOURCE_READ,
                "get_file",
                download_args(args.clone(), old_id, offset, CHUNK_MAX),
            )
            .await?;
        read_rejected(&stale, StatusCode::CONFLICT, "snapshot_changed")?;
        let renewed = self.owner.ok(SOURCE_READ, "get_file", args.clone()).await?;
        let new_id = field(&renewed["data"], "id")?;
        let new_etag = field(&renewed["data"], "etag")?;
        ensure!(
            new_etag != old_etag,
            "new download metadata kept the stale ETag"
        );
        let fresh = self
            .owner
            .ok(
                SOURCE_READ,
                "get_file",
                download_args(args, new_id, 0, CHUNK_MAX),
            )
            .await?;
        ensure!(
            fresh["revision"] == new_etag && fresh["data"]["base64"] == STANDARD.encode(AFTER),
            "rereading mutable data did not return the new snapshot",
        );
        Ok(())
    }
}

struct Trusted<'a> {
    client: &'a Client,
    base: &'a str,
    token: &'a str,
}

impl Trusted<'_> {
    async fn put(&self, project: &str, suffix: &str, body: &str) -> Result<()> {
        let url = format!(
            "{}/source/{project}/{suffix}",
            self.base.trim_end_matches('/')
        );
        let response = self
            .client
            .http()
            .put(url)
            .bearer_auth(self.token)
            .body(body.to_owned())
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == StatusCode::OK,
            "fixture update rejected: {}",
            response.status()
        );
        Ok(())
    }

    async fn compare_file(&self, project: &str, expected: &[u8]) -> Result<()> {
        let path = format!("/source/{project}/{PACKAGE}/{FILE}");
        let response =
            api_request(self.client, self.base, self.token, Method::GET, &path, None).await?;
        ensure!(
            response.status() == StatusCode::OK,
            "API could not read committed fixture"
        );
        let found = response
            .bytes()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            found.as_ref() == expected,
            "committed source bytes differ through the public API"
        );
        Ok(())
    }
}

fn file_names() -> impl Iterator<Item = String> {
    (0..100)
        .map(|index| format!("entry-{index:03}.bin"))
        .chain(std::iter::once(FILE.to_owned()))
}

fn check_file_page(page: &Value, expected: &[String]) -> Result<()> {
    let files = page["data"]["files"]
        .as_array()
        .context("missing file page")?;
    ensure!(
        files.len() == expected.len()
            && files
                .iter()
                .zip(expected)
                .all(|(entry, name)| entry["name"] == *name),
        "file pagination returned the wrong items, order, or count",
    );
    Ok(())
}

fn digest(bytes: &[u8]) -> String {
    crate::checksum::lowercase_hex(&Sha256::digest(bytes))
}

fn chunk(id: &str, offset: usize, bytes: &[u8]) -> Value {
    json!({"id": id, "offset": offset, "data": STANDARD.encode(bytes), "chunk_sha256": digest(bytes)})
}

fn download_args(mut args: Value, id: &str, offset: usize, length: usize) -> Value {
    args["handle"] = json!(id);
    args["offset"] = json!(offset);
    args["length"] = json!(length);
    args["encoding"] = json!("base64");
    args
}

pub(super) async fn run(
    client: &Client,
    api_base: &str,
    mcp_token: &str,
    api_token: &str,
    _other_api_token: &str,
    project: &str,
) -> Result<()> {
    let owner = Session {
        client,
        token: mcp_token,
    };
    let project = fixture_project(project, "transfer");
    let fixture = Fixture {
        owner,
        project: &project,
    };
    fixture.create().await?;
    let trusted = Trusted {
        client,
        base: api_base,
        token: api_token,
    };
    let result = async {
        let bytes = b"synthetic download/upload fixture\n"
            .iter()
            .copied()
            .cycle()
            .take(CHUNK_MAX + 17)
            .collect::<Vec<_>>();
        fixture.upload(&trusted, &bytes).await?;
        trusted.compare_file(&project, &bytes).await?;
        fixture.download(&bytes).await?;
        fixture.pages().await?;
        fixture.utf8(&trusted).await?;
        fixture.changed_etag(&trusted).await
    }
    .await;
    let cleanup = owner.delete_project(&project).await;
    result.and(cleanup)
}

pub(super) async fn start_expiry(
    client: &Client,
    mcp_token: &str,
    project: &str,
) -> Result<String> {
    let owner = Session {
        client,
        token: mcp_token,
    };
    let project = fixture_project(project, "transfer-expiry");
    let fixture = Fixture {
        owner,
        project: &project,
    };
    fixture.create().await?;
    let result = async {
        let opened = fixture.start(b"expired upload fixture").await?;
        Ok(field(&opened["data"], "upload_id")?.to_owned())
    }
    .await;
    if result.is_err() {
        owner.delete_project(&project).await?;
    }
    result
}

pub(super) async fn verify_expiry(
    client: &Client,
    mcp_token: &str,
    project: &str,
    id: &str,
) -> Result<()> {
    let owner = Session {
        client,
        token: mcp_token,
    };
    let project = fixture_project(project, "transfer-expiry");
    let fixture = Fixture {
        owner,
        project: &project,
    };
    let result = async {
        let reply = owner
            .call(
                SOURCE_WRITE,
                UPLOAD,
                fixture.stage(chunk(id, 0, b"expired upload fixture")),
            )
            .await?;
        rejected(&reply, "upload_expired")
    }
    .await;
    let cleanup = owner.delete_project(&project).await;
    result.and(cleanup)
}
