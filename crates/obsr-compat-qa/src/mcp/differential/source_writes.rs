use std::{collections::BTreeMap, fs};

use anyhow::{Context as _, Result, ensure};
use md5::{Digest as _, Md5};
use reqwest::Method;
use roxmltree::{Document, Node};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Api, Evidence, Osc, Tools, XML, assert_absent, canonical_xml, observe_osc, observe_write,
};
use crate::checksum::lowercase_hex;

const TOOL: &str = "obsr_source_write";
const PACKAGE: &str = "source-write-probe";
const FILE: &str = "source.txt";
const SEED: &str = "Immutable source write baseline\n";
const EDIT: &str = "Checked source file upload\n";
const DISCARD: &str = "Unpublished source to discard\n";
const STAGED: &str = "Publish the staged source\n";
const TEXT: &str = "application/octet-stream";

fn source(project: &str, package: &str) -> String {
    format!("/source/{project}/{package}")
}

fn file_digest(contents: &str) -> String {
    lowercase_hex(&Md5::digest(contents))
}

fn tree_digest(contents: Option<&str>) -> String {
    let mut md5 = Md5::new();
    if let Some(contents) = contents {
        md5.update(file_digest(contents));
        md5.update(b"  ");
        md5.update(FILE);
        md5.update(b"\n");
    }
    lowercase_hex(&md5.finalize())
}

fn parsed(bytes: &[u8]) -> Result<Document<'_>> {
    Ok(Document::parse(std::str::from_utf8(bytes)?)?)
}

fn revision_receipt(bytes: &[u8], revision: &str, digest: &str) -> Result<()> {
    let doc = parsed(bytes)?;
    let node = doc.root_element();
    ensure!(
        node.has_tag_name("revision")
            && node.attribute("rev") == Some(revision)
            && node
                .children()
                .find(|n| n.has_tag_name("srcmd5"))
                .and_then(|n| n.text())
                == Some(digest),
        "source revision receipt differs from expected revision or tree"
    );
    Ok(())
}

fn status_receipt(bytes: &[u8]) -> Result<Document<'_>> {
    let doc = parsed(bytes)?;
    let node = doc.root_element();
    ensure!(
        node.has_tag_name("status") && node.attribute("code") == Some("ok"),
        "source command did not return an OK XML status"
    );
    Ok(doc)
}

fn check_entry(node: Node<'_, '_>, contents: &str, require_size: bool) -> Result<()> {
    ensure!(
        node.has_tag_name("entry")
            && node.attribute("name") == Some(FILE)
            && node.attribute("md5") == Some(file_digest(contents).as_str())
            && (!require_size
                || node.attribute("size").and_then(|size| size.parse().ok())
                    == Some(contents.len())),
        "source directory does not describe the expected file"
    );
    Ok(())
}

fn directory(bytes: &[u8], revision: &str, contents: Option<&str>) -> Result<()> {
    let doc = parsed(bytes)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("directory")
            && root.attribute("error").is_none()
            && root.attribute("rev") == Some(revision)
            && root.attribute("srcmd5") == Some(tree_digest(contents).as_str()),
        "source directory differs from expected revision or tree"
    );
    let mut entries = root.children().filter(Node::is_element);
    if let Some(contents) = contents {
        check_entry(
            entries.next().context("missing source directory entry")?,
            contents,
            true,
        )?;
    }
    ensure!(
        entries.next().is_none(),
        "unexpected source directory entries"
    );
    Ok(())
}

async fn tree(
    api: &Api<'_>,
    path: &str,
    selector: &str,
    revision: &str,
    contents: Option<&str>,
) -> Result<()> {
    let listing = api.get(&format!("{path}?rev={selector}")).await?;
    directory(&listing.bytes, revision, contents)?;
    let file = format!("{path}/{FILE}?rev={selector}");
    if let Some(contents) = contents {
        ensure!(
            api.get(&file).await?.bytes == contents.as_bytes(),
            "source octets differ"
        );
    } else {
        assert_absent(api, &file).await?;
    }
    Ok(())
}

async fn xml_request(
    api: &Api<'_>,
    method: Method,
    path: &str,
    body: Option<(&str, &str)>,
) -> Result<Vec<u8>> {
    let response = api.body(method, path, body).await?;
    ensure!(
        response.mime.contains("xml"),
        "source command did not return XML"
    );
    Ok(response.bytes)
}

fn write_data(reply: &Value) -> Result<&Value> {
    let envelope = &reply["structuredContent"];
    ensure!(
        envelope["truncated"] == false && envelope["next_cursor"].is_null(),
        "incomplete MCP source receipt"
    );
    envelope.get("data").context("missing MCP source receipt")
}

fn write_xml(reply: &Value) -> Result<&[u8]> {
    Ok(write_data(reply)?["text"]
        .as_str()
        .context("missing XML in MCP source receipt")?
        .as_bytes())
}

fn compact_revision(reply: &Value, rev: u64) -> Result<()> {
    ensure!(
        write_data(reply)?["revision"].as_u64() == Some(rev)
            && reply["structuredContent"]["revision"] == format!("\"{rev}\""),
        "MCP checked file edit receipt does not identify the new revision"
    );
    Ok(())
}

async fn seed(api: &Api<'_>, path: &str) -> Result<()> {
    assert_absent(api, &format!("{path}/_meta")).await?;
    api.body(
        Method::PUT,
        &format!("{path}/_meta"),
        Some((XML, "<package><title>Source write probe</title></package>")),
    )
    .await?;
    let receipt = xml_request(
        api,
        Method::PUT,
        &format!("{path}/{FILE}"),
        Some((TEXT, SEED)),
    )
    .await?;
    revision_receipt(&receipt, "1", &tree_digest(Some(SEED)))?;
    tree(api, path, "latest", "1", Some(SEED)).await
}

struct Twins<'a, 'b> {
    api: &'a Api<'b>,
    tools: &'a Tools<'b>,
    projects: [&'a str; 2],
    paths: [String; 2],
}

impl Twins<'_, '_> {
    fn args(&self, action: &str, base: &str) -> Value {
        json!({"action": action, "project": self.projects[0], "package": PACKAGE, "if_match": base})
    }

    async fn state(&self, rev: &str, contents: Option<&str>) -> Result<()> {
        for path in &self.paths {
            tree(self.api, path, "latest", rev, contents).await?;
            tree(self.api, path, "1", "1", Some(SEED)).await?;
        }
        Ok(())
    }

    async fn put(&self) -> Result<()> {
        let mut args = self.args("put_file", "1");
        args["file"] = json!(FILE);
        args["body"] = json!(EDIT);
        compact_revision(&self.tools.call(TOOL, args).await?, 2)?;
        let direct = xml_request(
            self.api,
            Method::PUT,
            &format!("{}/{FILE}", self.paths[1]),
            Some((TEXT, EDIT)),
        )
        .await?;
        revision_receipt(&direct, "2", &tree_digest(Some(EDIT)))?;
        self.state("2", Some(EDIT)).await
    }

    async fn stage(&self, contents: &str) -> Result<()> {
        for path in &self.paths {
            let upload = format!("{path}/{FILE}?rev=upload");
            let receipt =
                xml_request(self.api, Method::PUT, &upload, Some((TEXT, contents))).await?;
            revision_receipt(&receipt, "upload", &tree_digest(Some(contents)))?;
            ensure!(
                self.api.get(&upload).await?.bytes == contents.as_bytes(),
                "expected unpublished source bytes"
            );
        }
        self.state("2", Some(EDIT)).await
    }

    async fn post(
        &self,
        action: &str,
        base: &str,
        command: &str,
        xml: Option<&str>,
    ) -> Result<(Value, Vec<u8>)> {
        let mut args = self.args(action, base);
        if let Some(xml) = xml {
            args["body"] = json!(xml);
        }
        let reply = self.tools.call(TOOL, args).await?;
        let direct = xml_request(
            self.api,
            Method::POST,
            &format!("{}?cmd={command}", self.paths[1]),
            xml.map(|body| (XML, body)),
        )
        .await?;
        Ok((reply, direct))
    }

    async fn discard_upload(&self) -> Result<()> {
        self.stage(DISCARD).await?;
        let (reply, direct) = self
            .post("delete_upload_revision", "2", "deleteuploadrev", None)
            .await?;
        status_receipt(write_xml(&reply)?)?;
        status_receipt(&direct)?;
        ensure!(
            canonical_xml(write_xml(&reply)?, &[])? == canonical_xml(&direct, &[])?,
            "discard receipts differ"
        );
        self.state("2", Some(EDIT)).await?;
        for path in &self.paths {
            ensure!(
                self.api
                    .get(&format!("{path}/{FILE}?rev=upload"))
                    .await?
                    .bytes
                    == EDIT.as_bytes(),
                "discard did not restore upload-view fallback to the checked-in file"
            );
        }
        Ok(())
    }

    async fn commit_upload(&self) -> Result<()> {
        self.stage(STAGED).await?;
        let (reply, direct) = self.post("commit", "2", "commit", None).await?;
        for receipt in [write_xml(&reply)?, &direct] {
            revision_receipt(receipt, "3", &tree_digest(Some(STAGED)))?;
        }
        self.state("3", Some(STAGED)).await?;
        for path in &self.paths {
            tree(self.api, path, "2", "2", Some(EDIT)).await?;
        }
        Ok(())
    }

    async fn commit_file_list(&self, contents: &str) -> Result<()> {
        let manifest = format!(
            r#"<directory><entry name="{FILE}" md5="{}"/></directory>"#,
            file_digest(contents)
        );
        let (reply, direct) = self
            .post("commit_file_list", "3", "commitfilelist", Some(&manifest))
            .await?;
        for receipt in [write_xml(&reply)?, &direct] {
            let doc = parsed(receipt)?;
            let root = doc.root_element();
            let mut entries = root.children().filter(Node::is_element);
            ensure!(
                root.has_tag_name("directory") && root.attribute("error") == Some("missing"),
                "file-list negotiation did not request the missing blob"
            );
            check_entry(
                entries.next().context("missing upload request entry")?,
                contents,
                false,
            )?;
            ensure!(
                entries.next().is_none(),
                "unexpected file-list upload requests"
            );
        }
        self.state("3", Some(STAGED)).await?;
        for path in &self.paths {
            let receipt = xml_request(
                self.api,
                Method::PUT,
                &format!("{path}/{FILE}?rev=repository"),
                Some((TEXT, contents)),
            )
            .await?;
            revision_receipt(&receipt, "repository", &tree_digest(None))?;
        }
        self.state("3", Some(STAGED)).await?;
        let (reply, direct) = self
            .post("commit_file_list", "3", "commitfilelist", Some(&manifest))
            .await?;
        for receipt in [write_xml(&reply)?, &direct] {
            directory(receipt, "4", Some(contents))?;
        }
        self.state("4", Some(contents)).await?;
        for path in &self.paths {
            tree(self.api, path, "3", "3", Some(STAGED)).await?;
        }
        Ok(())
    }

    async fn delete(&self, before: &str) -> Result<()> {
        let mut args = self.args("delete_file", "4");
        args["file"] = json!(FILE);
        compact_revision(&self.tools.call(TOOL, args).await?, 5)?;
        let direct = xml_request(
            self.api,
            Method::DELETE,
            &format!("{}/{FILE}", self.paths[1]),
            None,
        )
        .await?;
        status_receipt(&direct)?;
        self.state("5", None).await?;
        for path in &self.paths {
            tree(self.api, path, "4", "4", Some(before)).await?;
        }
        Ok(())
    }

    async fn copy(&self) -> Result<()> {
        let package = "source-write-copy";
        let mut args = self.args("copy", "\"0\"");
        args["package"] = json!(package);
        args["oproject"] = json!(self.projects[0]);
        args["opackage"] = json!(PACKAGE);
        args["orev"] = json!("1");
        for project in self.projects {
            assert_absent(self.api, &format!("{}/_meta", source(project, package))).await?;
        }
        let reply = self.tools.call(TOOL, args).await?;
        let project = self.projects[1];
        let direct = xml_request(
            self.api,
            Method::POST,
            &format!(
                "{}?cmd=copy&oproject={project}&opackage={PACKAGE}&orev=1",
                source(project, package)
            ),
            None,
        )
        .await?;
        for receipt in [write_xml(&reply)?, &direct] {
            revision_receipt(receipt, "1", &tree_digest(Some(SEED)))?;
        }
        for project in self.projects {
            tree(
                self.api,
                &source(project, package),
                "latest",
                "1",
                Some(SEED),
            )
            .await?;
        }
        self.state("2", Some(EDIT)).await
    }

    async fn branch(&self) -> Result<()> {
        let package = "source-write-branch";
        let mut args = self.args("branch", "\"0\"");
        args["target_project"] = json!(self.projects[0]);
        args["target_package"] = json!(package);
        args["rev"] = json!("1");
        for project in self.projects {
            assert_absent(self.api, &format!("{}/_meta", source(project, package))).await?;
        }
        let reply = self.tools.call(TOOL, args).await?;
        let project = self.projects[1];
        let direct = xml_request(
            self.api,
            Method::POST,
            &format!(
                "{}?cmd=branch&target_project={project}&target_package={package}&rev=1",
                self.paths[1]
            ),
            None,
        )
        .await?;
        for (project, receipt) in self.projects.into_iter().zip([write_xml(&reply)?, &direct]) {
            let doc = status_receipt(receipt)?;
            let root = doc.root_element();
            for (key, value) in [
                ("target_project", project),
                ("target_package", package),
                ("sourceproject", project),
                ("sourcepackage", PACKAGE),
            ] {
                ensure!(
                    root.children().any(|n| n.has_tag_name("data")
                        && n.attribute("name") == Some(key)
                        && n.text() == Some(value)),
                    "branch receipt does not identify its source and destination"
                );
            }
            branch_state(self.api, project, package).await?;
        }
        self.state("2", Some(EDIT)).await
    }
}

async fn branch_state(api: &Api<'_>, project: &str, package: &str) -> Result<()> {
    let target = source(project, package);
    let link = api.get(&format!("{target}/_link?rev=1")).await?;
    let doc = parsed(&link.bytes)?;
    let root = doc.root_element();
    let base = tree_digest(Some(SEED));
    ensure!(
        root.has_tag_name("link")
            && root.attribute("project").unwrap_or(project) == project
            && root.attribute("package") == Some(PACKAGE)
            && root.attribute("rev") == Some(base.as_str())
            && root.attribute("baserev") == Some(base.as_str())
            && root
                .children()
                .filter(|n| n.has_tag_name("patches"))
                .any(|n| n.children().any(|n| n.has_tag_name("branch"))),
        "branch link did not pin the historical origin tree"
    );
    for selector in ["latest", "1"] {
        let file = api
            .get(&format!("{target}/{FILE}?rev={selector}&expand=1"))
            .await?;
        ensure!(
            file.bytes == SEED.as_bytes(),
            "expanded branch did not read the pinned bytes"
        );
    }
    Ok(())
}

async fn osc_writes(
    api: &Api<'_>,
    osc: &Osc<'_>,
    project: &str,
    contents: &str,
    evidence: &mut BTreeMap<String, Evidence>,
) {
    for (index, python) in [false, true].into_iter().enumerate() {
        let consumer = if python { "python" } else { "rust" };
        let package = format!("{PACKAGE}-{consumer}");
        let path = source(project, &package);
        let cwd = osc.cwd(python);
        let put = async {
            seed(api, &path).await?;
            fs::write(cwd.join(FILE), EDIT)?;
            let receipt = osc
                .command(
                    python,
                    &cwd,
                    &["api", "-X", "PUT", "-T", FILE, &format!("{path}/{FILE}")],
                )
                .await?;
            revision_receipt(&receipt, "2", &tree_digest(Some(EDIT)))?;
            tree(api, &path, "latest", "2", Some(EDIT)).await?;
            tree(api, &path, "1", "1", Some(SEED)).await
        }
        .await;
        observe_osc(evidence, TOOL, "put_file", index, put.is_ok());
        if put.is_ok() {
            let commit = async {
                osc.command(python, &cwd, &["co", project, &package])
                    .await?;
                let wc = cwd.join(project).join(&package);
                fs::write(wc.join(FILE), contents)?;
                osc.command(python, &wc, &["ci", "-m", "Source write file-list probe"])
                    .await?;
                tree(api, &path, "latest", "3", Some(contents)).await?;
                tree(api, &path, "2", "2", Some(EDIT)).await
            }
            .await;
            observe_osc(evidence, TOOL, "commit_file_list", index, commit.is_ok());
        }
        let package = format!("source-write-copy-{consumer}");
        let copy = async {
            let path = source(project, &package);
            assert_absent(api, &format!("{path}/_meta")).await?;
            osc.command(
                python,
                &cwd,
                &["copypac", "-r", "1", project, PACKAGE, project, &package],
            )
            .await?;
            tree(api, &path, "latest", "1", Some(SEED)).await
        }
        .await;
        observe_osc(evidence, TOOL, "copy", index, copy.is_ok());
        let package = format!("source-write-branch-{consumer}");
        let branch = async {
            assert_absent(api, &format!("{}/_meta", source(project, &package))).await?;
            osc.command(
                python,
                &cwd,
                &["branch", "-r", "1", project, PACKAGE, project, &package],
            )
            .await?;
            branch_state(api, project, &package).await
        }
        .await;
        observe_osc(evidence, TOOL, "branch", index, branch.is_ok());
    }
}

fn record(
    evidence: &mut BTreeMap<String, Evidence>,
    action: &str,
    result: Result<()>,
) -> Result<()> {
    observe_write(
        evidence,
        TOOL,
        action,
        result
            .as_ref()
            .copied()
            .map_err(|_| anyhow::anyhow!("source effect did not match")),
    );
    result.with_context(|| format!("{TOOL}.{action}"))
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let twins = Twins {
        api,
        tools,
        projects,
        paths: projects.map(|project| source(project, PACKAGE)),
    };
    for path in &twins.paths {
        seed(api, path)
            .await
            .context("seed isolated source write fixture")?;
    }
    record(evidence, "put_file", twins.put().await)?;
    // Fork and copy must use revision 1 even though the source head is now 2.
    let copy = record(evidence, "copy", twins.copy().await);
    let branch = record(evidence, "branch", twins.branch().await);
    // A unique blob lets both paths independently negotiate a missing upload.
    let file_list_source = format!("Source file-list probe {}\n", Uuid::new_v4());
    let edits = async {
        record(
            evidence,
            "delete_upload_revision",
            twins.discard_upload().await,
        )?;
        record(evidence, "commit", twins.commit_upload().await)?;
        record(
            evidence,
            "commit_file_list",
            twins.commit_file_list(&file_list_source).await,
        )?;
        record(
            evidence,
            "delete_file",
            twins.delete(&file_list_source).await,
        )
    }
    .await;
    if let Some(osc) = osc {
        osc_writes(api, osc, projects[1], &file_list_source, evidence).await;
    }
    copy.and(branch).and(edits)
}
