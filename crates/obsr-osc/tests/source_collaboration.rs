#[path = "source_collaboration/branch.rs"]
mod branch;
#[path = "source_collaboration/copy.rs"]
mod copy;
#[path = "source_collaboration/descriptors.rs"]
mod descriptors;
#[path = "source_collaboration/rdiff.rs"]
mod rdiff;

use std::fs;

use tempfile::TempDir;
use tokio::process::Command;

fn osc(url: &str) -> (TempDir, Command) {
    let dir = tempfile::tempdir().expect("create CLI sandbox");
    let config = dir.path().join("oscrc");
    fs::write(
        &config,
        format!(
            "[general]\napiurl={url}\nhttp_retries=0\n[{url}]\nallow_http=1\noidc_token_store=file\n"
        ),
    )
    .expect("write test oscrc");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_osc"));
    cmd.env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", config)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .kill_on_drop(true);
    (dir, cmd)
}
