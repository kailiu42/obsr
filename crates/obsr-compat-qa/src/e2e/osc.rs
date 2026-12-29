use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use roxmltree::Document;
use tokio::process::Command;

use super::Run;

pub(super) const PROJECT: &str = "obsr-e2e:hello";
pub(super) const PACKAGE: &str = "obsr-e2e-hello";
const SPEC: &str = "obsr-e2e-hello.spec";
pub(super) const FILES: [&str; 2] = [SPEC, "hello.sh"];
const INITIAL_COMMENT: &str = "Add hello package";
const UPDATE_COMMENT: &str = "Update hello to 2.0";
const TARGET: [&str; 2] = ["standard", "x86_64"];

fn entries(text: &str, expected: &[&str]) -> Result<()> {
    let doc = Document::parse(text)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("directory"),
        "expected a source directory"
    );
    let found = root
        .children()
        .filter(|node| node.has_tag_name("entry"))
        .filter_map(|node| node.attribute("name"));
    ensure!(
        expected
            .iter()
            .all(|&name| found.clone().any(|entry| name == entry)),
        "source directory is missing expected entries: {expected:?}"
    );
    Ok(())
}

fn updated_spec(spec: &str) -> Result<String> {
    ensure!(
        spec.contains("Version:        1.0"),
        "fixture has unexpected version"
    );
    Ok(spec.replace("Version:        1.0", "Version:        2.0"))
}

impl Run {
    pub(super) fn write_osc_config(&self) -> Result<()> {
        let ca = self
            .ca
            .as_ref()
            .map(|path| format!("cafile = {}\n", path.display()))
            .unwrap_or_default();
        let rust = format!(
            "[general]\napiurl = {api}\n[{api}]\noidc_client_id = obsr-ci\n{ca}",
            api = self.api
        );
        let path = self.private.join("obsr.oscrc");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("creating {}", path.display()))?;
        file.write_all(rust.as_bytes())?;
        Ok(())
    }

    pub(super) fn osc_command(&self) -> Command {
        let mut cmd = Command::new(&self.osc);
        cmd.arg("--config")
            .arg(self.private.join("obsr.oscrc"))
            .env("OSC_OIDC_CLIENT_SECRET", &self.secret)
            .env_remove("OSC_ACCESS_TOKEN");
        cmd
    }

    pub(super) async fn osc_args(&self, args: &[&str], cwd: Option<&Path>) -> Result<String> {
        let mut cmd = self.osc_command();
        cmd.args(args);
        if let Some(cwd) = cwd {
            cmd.current_dir(cwd);
        }
        self.exec(&mut cmd).await
    }

    pub(super) async fn whois(&self) -> Result<()> {
        let output = self.osc_args(&["whois", "obsr-e2e"], None).await?;
        ensure!(
            output.contains("obsr-e2e"),
            "whois did not identify obsr-e2e"
        );
        Ok(())
    }

    pub(super) async fn project_meta(&self, kind: &str, project: &str, file: &str) -> Result<()> {
        self.exec(
            self.osc_command()
                .env_remove("OSC_OIDC_CLIENT_SECRET")
                .env("OSC_ACCESS_TOKEN", &self.admin_token)
                .args(["meta", kind, project, "-F"])
                .arg(self.root.join("e2e/fixtures").join(file)),
        )
        .await?;
        Ok(())
    }

    pub(super) async fn base_project(&self) -> Result<()> {
        self.project_meta("prj", "obsr-e2e:base", "meta/base.xml")
            .await?;
        self.project_meta("prjconf", "obsr-e2e:base", "base/prjconf")
            .await
    }

    pub(super) async fn hello_project(&self) -> Result<()> {
        self.project_meta("prj", PROJECT, "meta/hello.xml").await?;
        self.allow_containers(&[PROJECT]).await
    }

    pub(super) async fn hello_package(&self) -> Result<()> {
        let mut command = self.osc_command();
        command
            .args(["meta", "pkg", PROJECT, PACKAGE, "-F"])
            .arg(self.root.join("e2e/fixtures/meta/package.xml"));
        self.exec(&mut command).await?;
        Ok(())
    }

    pub(super) async fn checkout_commit(&self) -> Result<()> {
        self.osc_args(&["co", PROJECT, PACKAGE], None).await?;
        let wc = self.private.join(PROJECT).join(PACKAGE);
        for name in FILES {
            fs::copy(
                self.root.join("e2e/fixtures/hello").join(name),
                wc.join(name),
            )?;
        }
        self.osc_args(&["add", SPEC, "hello.sh"], Some(&wc)).await?;
        let status = self.osc_args(&["status"], Some(&wc)).await?;
        ensure!(
            FILES.iter().all(|name| status.contains(name)),
            "status does not show added sources"
        );
        let diff = self.osc_args(&["diff"], Some(&wc)).await?;
        ensure!(diff.contains(SPEC), "diff does not show the spec");
        self.osc_args(&["ci", "-m", INITIAL_COMMENT], Some(&wc))
            .await?;
        let spec_path = wc.join(SPEC);
        fs::write(&spec_path, updated_spec(&fs::read_to_string(&spec_path)?)?)?;
        self.osc_args(&["ci", "-m", UPDATE_COMMENT], Some(&wc))
            .await?;
        self.osc_args(&["up"], Some(&wc)).await?;
        ensure!(
            self.osc_args(&["status"], Some(&wc))
                .await?
                .trim()
                .is_empty(),
            "working copy is not clean after update"
        );
        Ok(())
    }

    pub(super) async fn source_readonly(&self) -> Result<()> {
        let about = self.get("/about").await?;
        ensure!(
            Document::parse(&about)?
                .root_element()
                .has_tag_name("about"),
            "expected an about document"
        );
        let project = format!("/source/{PROJECT}");
        let package = format!("{project}/{PACKAGE}");
        entries(&self.get("/source").await?, &[PROJECT])?;
        entries(&self.get(&project).await?, &[PACKAGE])?;
        entries(&self.get(&package).await?, &FILES)?;
        for (path, tag, name) in [
            (&project, "project", PROJECT),
            (&package, "package", PACKAGE),
        ] {
            let meta = self.get(&format!("{path}/_meta")).await?;
            let doc = Document::parse(&meta)?;
            let root = doc.root_element();
            ensure!(
                root.has_tag_name(tag) && root.attribute("name") == Some(name),
                "unexpected metadata for {name}"
            );
            if tag == "package" {
                ensure!(
                    root.attribute("project") == Some(PROJECT),
                    "wrong package project"
                );
            }
        }
        let spec = self.get(&format!("{package}/{SPEC}")).await?;
        let fixture = self.root.join("e2e/fixtures/hello");
        ensure!(
            spec == updated_spec(&fs::read_to_string(fixture.join(SPEC))?)?,
            "committed spec does not match the updated source fixture"
        );
        let history = self.get(&format!("{package}/_history")).await?;
        let doc = Document::parse(&history)?;
        let root = doc.root_element();
        let expected = [("1", INITIAL_COMMENT), ("2", UPDATE_COMMENT)];
        let revisions = root.children().filter(|node| node.has_tag_name("revision"));
        ensure!(
            root.has_tag_name("revisionlist")
                && revisions
                    .map(|node| {
                        let comment = node.children().find(|child| child.has_tag_name("comment"));
                        (
                            node.attribute("rev"),
                            comment.and_then(|child| child.text()),
                        )
                    })
                    .eq(expected.map(|(rev, comment)| (Some(rev), Some(comment)))),
            "source history does not contain the two expected commits in order"
        );
        Ok(())
    }

    pub(super) async fn build_readonly(&self) -> Result<()> {
        self.succeeded_build_result().await?;
        let output = self.osc_args(&["results", PROJECT, PACKAGE], None).await?;
        ensure!(
            output.lines().any(|line| {
                let mut columns = line.split_whitespace();
                columns.by_ref().take(3).eq([TARGET[0], TARGET[1], PACKAGE])
                    && columns
                        .next()
                        .is_some_and(|code| code.trim_end_matches('*') == "succeeded")
            }),
            "Rust CLI results did not report a succeeded build for the expected target"
        );
        Ok(())
    }

    pub(super) async fn build_log(&self) -> Result<()> {
        let path = format!(
            "/build/{PROJECT}/{}/{}/{PACKAGE}/_log?nostream=1&last=1",
            TARGET[0], TARGET[1]
        );
        ensure!(
            self.get(&path).await?.contains(".rpm"),
            "HTTP build log does not mention an RPM"
        );
        let output = self
            .osc_args(&["rbl", PROJECT, PACKAGE, TARGET[0], TARGET[1]], None)
            .await?;
        ensure!(
            output.contains(".rpm"),
            "Rust CLI build log does not mention an RPM"
        );
        Ok(())
    }
}
