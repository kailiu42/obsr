use std::env;
use std::io;
use std::path::Path;
use std::process::Stdio;

use anyhow::{Context as _, Result, bail};

pub(crate) async fn edit(file: &Path) -> Result<()> {
    let editor = env::var("VISUAL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            env::var("EDITOR")
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .unwrap_or_else(|| {
            if cfg!(windows) {
                "notepad".into()
            } else {
                "vi".into()
            }
        });
    let parts = shell_words::split(&editor).context("invalid editor command")?;
    let Some((program, arguments)) = parts.split_first() else {
        bail!("invalid editor command");
    };
    let status = tokio::process::Command::new(program)
        .args(arguments)
        .arg(file)
        .stdout(editor_stdout()?)
        .kill_on_drop(true)
        .status()
        .await
        .context("could not run editor")?;
    if !status.success() {
        bail!("editor exited with {status}");
    }
    Ok(())
}

#[cfg(unix)]
fn editor_stdout() -> io::Result<Stdio> {
    use std::os::fd::AsFd as _;
    Ok(Stdio::from(io::stderr().as_fd().try_clone_to_owned()?))
}

#[cfg(windows)]
fn editor_stdout() -> io::Result<Stdio> {
    use std::os::windows::io::AsHandle as _;
    Ok(Stdio::from(io::stderr().as_handle().try_clone_to_owned()?))
}
