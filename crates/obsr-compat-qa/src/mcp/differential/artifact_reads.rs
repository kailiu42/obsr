use std::{collections::BTreeSet, env, path::Path, time::Duration};

use anyhow::{Context as _, Result, ensure};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use md5::Digest as _;
use reqwest::Method;
use roxmltree::Document;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::Mutex;

use super::{
    ARCH, Api, Audience, Authority, Client, Osc, REPO, ReadDetail, Representation, Role, Tools,
    osc_actions, reads, report, same,
};
use crate::checksum::lowercase_hex;

mod matrix;

pub(in crate::mcp) use matrix::{gate, is_matrix_action};

const ARTIFACT: &str = "obsr_artifact_read";
const SOURCE: &str = "obsr_source_read";
const CHUNK: usize = 48 * 1024;
const LOG_BYTES: usize = 4096;
const LOG_CURSOR: u64 = 17;

#[derive(Deserialize, Serialize)]
struct Observation {
    action: String,
    scope: String,
    matched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    osc: Option<[bool; 2]>,
}

impl Observation {
    fn passed(&self) -> bool {
        self.matched && self.osc.is_none_or(|results| results == [true; 2])
    }

    fn compare(&mut self, result: Result<()>) {
        self.matched = result.is_ok();
        if let Err(error) = result {
            eprintln!("MCP artifact {} {}: {error:#}", self.action, self.scope);
        }
    }
}

struct Probe {
    tool: &'static str,
    action: &'static str,
    scope: &'static str,
    path: String,
    args: Value,
    oracle: Oracle,
}

#[derive(Clone, Copy)]
enum Oracle {
    Page(fn(&Representation) -> Result<()>),
    BinaryList,
    Download(fn(&[u8]) -> Result<()>),
    Archive,
    FinishedLog,
}

struct Target<'a> {
    project: &'a str,
    package: &'a str,
    artifact: &'a str,
    published: &'a str,
    kind: Format,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Format {
    Rpm,
    Deb,
}

impl Format {
    fn report(self) -> &'static str {
        match self {
            Self::Rpm => "artifact-reads-rpm.json",
            Self::Deb => "artifact-reads-deb.json",
        }
    }
}

impl Target<'_> {
    fn probes(&self) -> Vec<Probe> {
        let Self {
            project,
            package,
            artifact,
            published,
            kind,
        } = *self;
        let build = format!("/build/{project}/{REPO}/{ARCH}/{package}");
        let ui_package = format!("/ui-api/v1/projects/{project}/packages/{package}");
        let ui = format!("{ui_package}/repositories/{REPO}/{ARCH}");
        let repo = format!("/published/{project}/{REPO}");
        let build_args =
            || json!({"project": project, "package": package, "repository": REPO, "arch": ARCH});
        let repo_args = || json!({"project": project, "repository": REPO});
        let source_args = || json!({"project": project, "package": package});
        let probe = |tool, action, scope, path, mut args: Value, oracle| {
            args["action"] = json!(action);
            Probe {
                tool,
                action,
                scope,
                path,
                args,
                oracle,
            }
        };
        let binary: fn(&[u8]) -> Result<()> = match kind {
            Format::Rpm => rpm,
            Format::Deb => deb,
        };
        let mut args = build_args();
        args["file"] = json!(artifact);
        let legacy_binary = probe(
            ARTIFACT,
            "binaries_download",
            "build_binary",
            format!("{build}/{artifact}"),
            args,
            Oracle::Download(binary),
        );
        let mut args = build_args();
        args["filename"] = json!(artifact);
        let web_binary = probe(
            ARTIFACT,
            "download_build_binary",
            "build_binary",
            format!("{ui}/binaries/{artifact}"),
            args,
            Oracle::Download(binary),
        );
        let mut args = build_args();
        args["binary"] = json!([artifact]);
        let cpio = probe(
            ARTIFACT,
            "cpio",
            "selected_binary_archive",
            format!("{build}?view=cpio&binary={artifact}"),
            args,
            Oracle::Archive,
        );
        let mut args = build_args();
        args["last"] = json!("1");
        args["end"] = json!(LOG_BYTES.to_string());
        let log = probe(
            ARTIFACT,
            "log_get",
            "bounded_archived_log",
            format!("{build}/_log?last=1&end={LOG_BYTES}"),
            args,
            Oracle::Download(bounded_log),
        );
        let mut args = build_args();
        args["last"] = json!("1");
        let log_metadata = probe(
            ARTIFACT,
            "log_metadata",
            "archived_log_entry",
            format!("{build}/_log?view=entry&last=1"),
            args,
            Oracle::Page(log_entry),
        );
        let mut args = build_args();
        args["tail_bytes"] = json!(LOG_BYTES.to_string());
        let get_log = probe(
            ARTIFACT,
            "get_build_log",
            "bounded_archived_tail",
            format!("{ui}/log?tail_bytes={LOG_BYTES}"),
            args,
            Oracle::Page(log_tail),
        );
        let mut args = build_args();
        args["which"] = json!("last");
        let download_log = probe(
            ARTIFACT,
            "download_build_log",
            "archived_log",
            format!("{ui}/log/download?which=last"),
            args,
            Oracle::Download(nonempty),
        );
        let mut args = build_args();
        args["offset"] = json!(LOG_CURSOR.to_string());
        let stream = probe(
            ARTIFACT,
            "stream_build_log",
            "completed_attempt_end_only",
            format!("{ui}/log/events?offset={LOG_CURSOR}"),
            args,
            Oracle::FinishedLog,
        );
        let published_file = |scope, path: &str, validate| {
            let mut args = repo_args();
            args["path"] = json!(path);
            probe(
                ARTIFACT,
                "published_descendant",
                scope,
                format!("{repo}/{path}"),
                args,
                Oracle::Download(validate),
            )
        };
        let mut args = source_args();
        args["limit"] = json!("1");
        let mut probes = vec![
            probe(
                ARTIFACT,
                "binaries_list",
                "nonempty_build_listing",
                build,
                build_args(),
                Oracle::BinaryList,
            ),
            probe(
                ARTIFACT,
                "list_build_binaries",
                "nonempty_build_listing",
                format!("{ui}/binaries"),
                build_args(),
                Oracle::BinaryList,
            ),
            legacy_binary,
            web_binary,
            cpio,
            log,
            log_metadata,
            get_log,
            download_log,
            stream,
            probe(
                ARTIFACT,
                "published_repository",
                "published_directory",
                repo.clone(),
                repo_args(),
                Oracle::Page(published_directory),
            ),
            published_file("published_binary", published, binary),
            probe(
                SOURCE,
                "history",
                "committed_source_revision",
                format!("/source/{project}/{package}/_history"),
                source_args(),
                Oracle::Page(source_history),
            ),
            probe(
                SOURCE,
                "list_revisions",
                "committed_source_revision",
                format!("{ui_package}/revisions?limit=1"),
                args,
                Oracle::Page(source_revision),
            ),
        ];
        match kind {
            Format::Rpm => {
                probes.push(published_file(
                    "rpm_repomd",
                    "repodata/repomd.xml",
                    rpm_index,
                ));
            }
            Format::Deb => {
                probes.push(published_file("deb_release", "Release", deb_release));
                probes.push(published_file("deb_packages", "Packages", deb_index));
            }
        }
        probes
    }
}

fn nonempty(bytes: &[u8]) -> Result<()> {
    ensure!(!bytes.is_empty(), "fixture response is empty");
    Ok(())
}

fn rpm(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.starts_with(b"\xed\xab\xee\xdb"),
        "fixture is not an RPM"
    );
    Ok(())
}

fn deb(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.starts_with(b"!<arch>\ndebian-binary"),
        "fixture is not a DEB"
    );
    Ok(())
}

fn cpio_member(bytes: &[u8], artifact: &str) -> Result<()> {
    let mut found = false;
    crate::cpio::for_each_member(bytes, |name, payload| {
        ensure!(
            !found && name == artifact && !payload.is_empty(),
            "unexpected package member in fixture archive"
        );
        found = true;
        Ok(())
    })?;
    ensure!(found, "fixture archive omitted the selected binary");
    Ok(())
}

fn binary_listing(representation: &Representation, artifact: &str) -> Result<()> {
    let found = if representation.mime == "application/json" {
        let value: Value = serde_json::from_slice(&representation.bytes)?;
        value.as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item["filename"] == artifact && item["size"].as_u64().is_some_and(|size| size > 0)
            })
        })
    } else {
        let xml = Document::parse(std::str::from_utf8(&representation.bytes)?)?;
        xml.root_element().children().any(|item| {
            item.has_tag_name("binary")
                && item.attribute("filename") == Some(artifact)
                && item
                    .attribute("size")
                    .and_then(|size| size.parse::<u64>().ok())
                    .is_some_and(|size| size > 0)
        })
    };
    ensure!(found, "build listing omitted the produced binary");
    Ok(())
}

fn bounded_log(bytes: &[u8]) -> Result<()> {
    nonempty(bytes)?;
    ensure!(
        bytes.len() <= LOG_BYTES,
        "legacy log range exceeded its bound"
    );
    Ok(())
}

fn log_entry(representation: &Representation) -> Result<()> {
    let xml = Document::parse(std::str::from_utf8(&representation.bytes)?)?;
    ensure!(
        xml.root_element().children().any(|entry| {
            entry.has_tag_name("entry")
                && entry.attribute("name") == Some("_log")
                && entry
                    .attribute("size")
                    .and_then(|size| size.parse::<u64>().ok())
                    .is_some_and(|size| size > 0)
        }),
        "fixture has no nonempty archived log entry"
    );
    Ok(())
}

fn log_tail(representation: &Representation) -> Result<()> {
    let json: Value = serde_json::from_slice(&representation.bytes)?;
    let start = json["start_offset"].as_u64().context("missing log start")?;
    let end = json["end_offset"].as_u64().context("missing log end")?;
    ensure!(
        json["state"] == "archived"
            && json["attempt"].is_null()
            && end > start
            && end - start <= LOG_BYTES as u64
            && json["text"].as_str().is_some_and(|text| !text.is_empty()),
        "fixture has no bounded archived log tail"
    );
    Ok(())
}

fn published_directory(representation: &Representation) -> Result<()> {
    let xml = Document::parse(std::str::from_utf8(&representation.bytes)?)?;
    ensure!(
        xml.root_element().has_tag_name("directory")
            && xml
                .root_element()
                .children()
                .any(|entry| entry.has_tag_name("entry")),
        "published repository directory is empty"
    );
    Ok(())
}

fn rpm_index(bytes: &[u8]) -> Result<()> {
    let xml = Document::parse(std::str::from_utf8(bytes)?)?;
    ensure!(
        xml.root_element().has_tag_name("repomd")
            && xml.root_element().children().any(|data| {
                data.has_tag_name("data") && data.attribute("type") == Some("primary")
            }),
        "published RPM index lacks primary metadata"
    );
    Ok(())
}

fn deb_release(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    ensure!(
        text.lines().any(|line| line == "SHA256:")
            && text
                .lines()
                .any(|line| line.split_whitespace().last() == Some("Packages")),
        "published DEB release has no Packages checksums"
    );
    Ok(())
}

fn deb_index(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes)?;
    ensure!(
        text.split("\n\n").any(|paragraph| {
            paragraph
                .lines()
                .any(|line| line == "Package: obsr-support")
                && paragraph.lines().any(|line| {
                    line.strip_prefix("SHA256: ")
                        .is_some_and(|digest| valid_hex(digest, 64))
                })
        }),
        "published DEB index has no fixture package checksum"
    );
    Ok(())
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn source_history(representation: &Representation) -> Result<()> {
    let xml = Document::parse(std::str::from_utf8(&representation.bytes)?)?;
    let root = xml.root_element();
    let rev = root
        .children()
        .find(|node| node.has_tag_name("revision"))
        .context("missing committed source revision")?;
    ensure!(
        root.has_tag_name("revisionlist")
            && rev.attribute("rev") == Some("1")
            && rev.children().any(|node| {
                node.has_tag_name("srcmd5")
                    && node.text().is_some_and(|digest| valid_hex(digest, 32))
            })
            && rev.children().any(|node| {
                node.has_tag_name("comment") && node.text() == Some("MCP lifecycle fixture")
            }),
        "legacy source history does not contain the fixture commit"
    );
    Ok(())
}

fn source_revision(representation: &Representation) -> Result<()> {
    let json: Value = serde_json::from_slice(&representation.bytes)?;
    ensure!(
        json["items"].as_array().is_some_and(|items| {
            matches!(items.as_slice(), [rev] if rev["rev"] == 1
                && rev["srcmd5"].as_str().is_some_and(|digest| valid_hex(digest, 32))
                && rev["comment"] == "MCP lifecycle fixture")
        }),
        "Web source history does not contain the fixture commit"
    );
    Ok(())
}

async fn download(tools: &Tools<'_>, probe: &Probe, direct: &[u8]) -> Result<()> {
    let result = tools.call(probe.tool, probe.args.clone()).await?;
    let descriptor = &result["structuredContent"]["data"];
    let handle = descriptor["id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .context("missing download handle")?;
    let etag = descriptor["etag"]
        .as_str()
        .filter(|tag| !tag.is_empty())
        .context("missing download validator")?;
    let size = direct.len() as u64;
    if !descriptor["size"].is_null() {
        ensure!(
            descriptor["size"].as_u64() == Some(size),
            "download size differs from direct API"
        );
    }
    if let Some(digest) = descriptor.get("digest") {
        ensure!(
            digest.as_str() == Some(lowercase_hex(&Sha256::digest(direct)).as_str()),
            "download digest differs from direct API"
        );
    }
    let mut args = probe.args.clone();
    args["handle"] = json!(handle);
    args["encoding"] = json!("base64");
    args["length"] = json!(CHUNK);
    for (index, expected) in direct.chunks(CHUNK).enumerate() {
        let offset = (index * CHUNK) as u64;
        args["offset"] = json!(offset);
        let result = tools.call(probe.tool, args.clone()).await?;
        let envelope = &result["structuredContent"];
        let chunk = &envelope["data"];
        let bytes =
            BASE64_STANDARD.decode(chunk["base64"].as_str().context("missing download bytes")?)?;
        ensure!(
            envelope["revision"] == etag
                && chunk["byte_offset"].as_u64() == Some(offset)
                && bytes == expected,
            "download revision, offset or bytes differ"
        );
        if let Some(total) = chunk.get("total_bytes") {
            ensure!(
                total.as_u64() == Some(size),
                "download reported an incorrect total"
            );
        }
        let end = offset + bytes.len() as u64;
        if end == size {
            ensure!(
                chunk.get("next_offset").is_none() && chunk["total_bytes"].as_u64() == Some(size),
                "download did not terminate at the direct response length"
            );
        } else {
            ensure!(
                chunk["next_offset"].as_u64() == Some(end),
                "download continuation is not contiguous"
            );
        }
    }
    Ok(())
}

async fn completed_log(tools: &Tools<'_>, probe: &Probe, direct: &Representation) -> Result<()> {
    ensure!(
        direct.mime == "text/event-stream",
        "expected Web log event stream"
    );
    let sse = std::str::from_utf8(&direct.bytes)?;
    let mut end = None;
    for event in sse.split("\n\n") {
        let Some(name) = event.lines().find_map(|line| line.strip_prefix("event: ")) else {
            continue;
        };
        ensure!(
            matches!(name, "status" | "end") && end.is_none(),
            "completed attempt produced live log events"
        );
        if name == "end" {
            let data = event
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .context("missing Web end event data")?;
            end = Some(serde_json::from_str::<Value>(data)?);
        }
    }
    let end = end.context("missing Web end event")?;
    ensure!(
        end["offset"] == LOG_CURSOR && end.get("attempt") == Some(&Value::Null),
        "unexpected Web end cursor"
    );
    let result = tools.call(probe.tool, probe.args.clone()).await?;
    ensure!(
        result["structuredContent"]["data"]
            == json!({
                "attempt": null, "offset": end["offset"], "next_offset": end["offset"],
                "restarted": false, "finished": true, "text": ""
            }),
        "MCP completed attempt disagrees with Web log end event"
    );
    Ok(())
}

async fn observe(
    api: &Api<'_>,
    tools: &Tools<'_>,
    osc: Option<&Osc<'_>>,
    osc_actions: &BTreeSet<String>,
    probe: &Probe,
    artifact: &str,
) -> Observation {
    let action = super::key(probe.tool, probe.action);
    let mut observation = Observation {
        osc: osc_actions.contains(&action).then_some([false; 2]),
        action,
        scope: probe.scope.to_owned(),
        matched: false,
    };
    let direct = match tokio::time::timeout(Duration::from_secs(15), api.get(&probe.path)).await {
        Ok(Ok(direct)) => direct,
        Ok(Err(error)) => {
            observation.compare(Err(error.context("artifact direct API read")));
            return observation;
        }
        Err(error) => {
            observation.compare(Err(
                anyhow::Error::new(error).context("artifact direct API deadline")
            ));
            return observation;
        }
    };
    observation.compare(
        async {
            match probe.oracle {
                Oracle::Page(_) | Oracle::BinaryList => {
                    match probe.oracle {
                        Oracle::Page(validate) => validate(&direct)?,
                        _ => binary_listing(&direct, artifact)?,
                    }
                    let operation = reads()
                        .find(|read| read.tool == probe.tool && read.action == probe.action)
                        .context("artifact action missing from read inventory")?;
                    let mcp = super::mcp_representation(
                        tools,
                        operation,
                        probe.args.clone(),
                        &direct.mime,
                        &mut Vec::new(),
                        &mut ReadDetail::default(),
                    )
                    .await?;
                    same(&direct, &mcp)
                }
                Oracle::Download(validate) => {
                    validate(&direct.bytes)?;
                    download(tools, probe, &direct.bytes).await
                }
                Oracle::Archive => {
                    cpio_member(&direct.bytes, artifact)?;
                    download(tools, probe, &direct.bytes).await
                }
                Oracle::FinishedLog => completed_log(tools, probe, &direct).await,
            }
        }
        .await,
    );
    if let (Some(osc), Some(results)) = (osc, observation.osc.as_mut()) {
        let oracle = super::Oracle {
            method: Method::GET,
            path: probe.path.clone(),
            args: Value::Null,
        };
        for (index, python) in [false, true].into_iter().enumerate() {
            match osc.oracle(python, &oracle, &direct).await {
                Ok(()) => results[index] = true,
                Err(error) => {
                    let consumer = if python {
                        "Python osc"
                    } else {
                        "Rust obsr-osc"
                    };
                    eprintln!(
                        "MCP artifact {} {} {consumer}: {error:#}",
                        observation.action, observation.scope
                    );
                }
            }
        }
    }
    observation
}

pub(in crate::mcp) async fn run(
    client: &Client,
    authority: &Authority,
    project: &str,
    package: &str,
    artifact: &str,
    published_path: &str,
    evidence: &Path,
) -> Result<()> {
    let (kind, project_suffix, directory, suffix) = match package {
        "obsr-e2e-hello" => (Format::Rpm, "rpm", "noarch", ".noarch.rpm"),
        "obsr-support" => (Format::Deb, "deb", "all", "_all.deb"),
        _ => anyhow::bail!("unsupported artifact fixture package"),
    };
    ensure!(
        project.rsplit_once(':').is_some_and(|(prefix, suffix)| {
            suffix == project_suffix
                && prefix.starts_with("obsr-mcp-")
                && prefix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }) && artifact.ends_with(suffix)
            && artifact
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            && published_path.split_once('/') == Some((directory, artifact)),
        "invalid disposable artifact fixture"
    );
    let target = Target {
        project,
        package,
        artifact,
        published: published_path,
        kind,
    };
    let api_token = authority.human(Role::Admin, Audience::Api).await?;
    let read_token = authority.human(Role::Admin, Audience::ReadOnly).await?;
    let origin = authority.api_url("/")?;
    let ca = env::var_os("OBSR_MCP_CA").map(std::path::PathBuf::from);
    let api = Api {
        client: Client::new(origin.as_str(), ca.as_deref())?,
        authority,
        token: Mutex::new(api_token),
        bff: authority.bff(Role::Admin).await?,
    };
    let ro = Tools::new(client, read_token.token(), "/readonly");
    let osc_actions = osc_actions()?;
    let osc = Osc::new(&api).ok();
    let probes = target.probes();
    let mut observations = Vec::with_capacity(probes.len());
    for probe in &probes {
        observations.push(observe(&api, &ro, osc.as_ref(), &osc_actions, probe, artifact).await);
    }
    report::write(evidence, kind.report(), &observations)?;
    ensure!(
        observations.iter().all(Observation::passed),
        "live artifact read comparison failed"
    );
    Ok(())
}
