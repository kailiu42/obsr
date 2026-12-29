use std::fs;

use anyhow::Result;
use obsr_osc_core::testing::ScriptedServer;
use tempfile::TempDir;
use tokio::process::Command;

pub const SPEC: &[u8] =
    b"Name: pkg\nVersion: 1\nRelease: 1\nSummary: Local build test\nLicense: MIT\n";

pub fn setup(server: &ScriptedServer) -> Result<TempDir> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let api = server.uri();
    fs::write(
        path.join("oscrc"),
        format!(
            "[general]\napiurl={api}\npackagecachedir=cache\nbuild-root=roots/%(repo)s-%(arch)s\n[{api}]\nallow_http=1\noidc_token_store=file\n"
        ),
    )?;
    let store = path.join(".osc");
    fs::create_dir_all(store.join("sources"))?;
    for (name, value) in [
        ("_project", "P\n".to_owned()),
        ("_package", "pkg\n".to_owned()),
        ("_apiurl", format!("{api}\n")),
        ("_osclib_version", "2.0\n".to_owned()),
    ] {
        fs::write(store.join(name), value)?;
    }
    fs::write(path.join("pkg.spec"), SPEC)?;
    Ok(dir)
}

pub fn configure_command(mut command: Command, dir: &TempDir, args: &[&str]) -> Command {
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir.path())
        .env("OSC_CONFIG", dir.path().join("oscrc"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .args(args)
        .kill_on_drop(true);
    command
}
