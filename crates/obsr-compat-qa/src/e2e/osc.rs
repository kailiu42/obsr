use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use tokio::process::Command;

use super::Run;

const PROJECT: &str = "obsr-e2e:hello";
const PACKAGE: &str = "obsr-e2e-hello";

impl Run {
    pub(super) fn write_configs(&self) -> Result<()> {
        let ca = self
            .ca
            .as_ref()
            .map(|path| format!("cafile = {}\n", path.display()))
            .unwrap_or_default();
        let rust = format!(
            "[general]\napiurl = {api}\n[{api}]\noidc_client_id = obsr-ci\n{ca}",
            api = self.api
        );
        // Python osc requires a credential manager even for Bearer-only
        // requests. Defer password acquisition; never store a Basic password.
        let python = format!(
            "[general]\napiurl = {api}\nuse_keyring = 0\n[{api}]\nuser = obsr-e2e\ncredentials_mgr_class = osc.credentials.TransientCredentialsManager\nhttp_headers =\n    Authorization: Bearer {token}\n{ca}",
            api = self.api,
            token = self.token,
        );
        for (name, content) in [("obsr.oscrc", rust), ("python.oscrc", python)] {
            let path = self.private.join(name);
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .with_context(|| format!("creating {}", path.display()))?;
            file.write_all(content.as_bytes())?;
        }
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

    pub(super) fn python_command(&self) -> Command {
        let mut cmd = Command::new(&self.python_osc);
        cmd.arg("--config").arg(self.private.join("python.oscrc"));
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

    pub(super) async fn python_args(&self, args: &[&str], cwd: Option<&Path>) -> Result<String> {
        let mut cmd = self.python_command();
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
        for name in ["obsr-e2e-hello.spec", "hello.sh"] {
            fs::copy(
                self.root.join("e2e/fixtures/hello").join(name),
                wc.join(name),
            )?;
        }
        self.osc_args(&["add", "obsr-e2e-hello.spec", "hello.sh"], Some(&wc))
            .await?;
        let status = self.osc_args(&["status"], Some(&wc)).await?;
        ensure!(
            status.contains("obsr-e2e-hello.spec") && status.contains("hello.sh"),
            "status does not show added sources"
        );
        let diff = self.osc_args(&["diff"], Some(&wc)).await?;
        ensure!(
            diff.contains("obsr-e2e-hello.spec"),
            "diff does not show the spec"
        );
        self.osc_args(&["ci", "-m", "Add hello package"], Some(&wc))
            .await?;
        let spec_path = wc.join("obsr-e2e-hello.spec");
        let spec = fs::read_to_string(&spec_path)?;
        ensure!(
            spec.contains("Version:        1.0"),
            "fixture has unexpected version"
        );
        fs::write(
            &spec_path,
            spec.replace("Version:        1.0", "Version:        2.0"),
        )?;
        self.osc_args(&["ci", "-m", "Update hello to 2.0"], Some(&wc))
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

    pub(super) async fn readonly(&self) -> Result<()> {
        for args in [
            &["api", "/about"][..],
            &["ls"][..],
            &["ls", PROJECT][..],
            &["ls", PROJECT, PACKAGE][..],
            &["meta", "prj", PROJECT][..],
            &["meta", "pkg", PROJECT, PACKAGE][..],
            &["cat", PROJECT, PACKAGE, "obsr-e2e-hello.spec"][..],
            &["log", PROJECT, PACKAGE][..],
        ] {
            self.python_args(args, None).await?;
        }
        let upstream = self.private.join("upstream");
        fs::create_dir_all(&upstream)?;
        self.python_args(&["co", PROJECT, PACKAGE], Some(&upstream))
            .await?;
        let wc = upstream.join(PROJECT).join(PACKAGE);
        ensure!(
            self.osc_args(&["status"], Some(&wc))
                .await?
                .trim()
                .is_empty(),
            "upstream working copy is not clean in obsr-osc"
        );
        Ok(())
    }

    pub(super) async fn upstream_build(&self) -> Result<()> {
        self.python_args(&["results", PROJECT, PACKAGE], None)
            .await?;
        let output = self
            .python_args(&["rbl", PROJECT, PACKAGE, "standard", "x86_64"], None)
            .await?;
        ensure!(
            output.contains(".rpm"),
            "upstream build log does not mention an RPM"
        );
        Ok(())
    }

    pub(super) async fn build_log(&self) -> Result<()> {
        let output = self
            .osc_args(&["rbl", PROJECT, PACKAGE, "standard", "x86_64"], None)
            .await?;
        ensure!(output.contains(".rpm"), "build log does not mention an RPM");
        Ok(())
    }
}
