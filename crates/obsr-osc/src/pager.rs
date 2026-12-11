use std::env;
use std::io::{self, IsTerminal as _, Write as _};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use obsr_osc_core::util::sanitize;

pub(crate) fn write(bytes: &[u8], bypass: bool) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if bypass {
        return Ok(io::stdout().lock().write_all(bytes)?);
    }
    let bytes = sanitize(bytes);
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Ok(io::stdout().lock().write_all(&bytes)?);
    }
    let pager = env::var("PAGER")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let pager = pager
        .as_deref()
        .unwrap_or(if cfg!(windows) { "more" } else { "less" });
    let args = shell_words::split(pager).context("invalid pager command")?;
    let Some((program, args)) = args.split_first() else {
        bail!("invalid pager command");
    };
    let mut less = env::var("LESS").unwrap_or_default();
    if !less.contains("-R") {
        less.push_str(" -R");
    }
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(&bytes)?;
    file.flush()?;
    let status = Command::new(program)
        .args(args)
        .arg(file.path())
        .env("LESS", less)
        .status()?;
    if !status.success() {
        bail!("pager exited with {status}");
    }
    Ok(())
}

pub(crate) fn diff(bytes: &[u8], bypass: bool) -> Result<()> {
    if bypass || !io::stdout().is_terminal() {
        return write(bytes, bypass);
    }
    let mut colored = Vec::with_capacity(bytes.len());
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if index != 0 {
            colored.push(b'\n');
        }
        let color: &[u8] = if line.starts_with(b"+++ ")
            || line.starts_with(b"--- ")
            || line.starts_with(b"Index:")
        {
            b"\x1b[1m"
        } else {
            match line.first() {
                Some(b'+') => b"\x1b[32m",
                Some(b'-') => b"\x1b[31m",
                Some(b'@') => b"\x1b[96m",
                _ => b"",
            }
        };
        colored.extend_from_slice(color);
        let end = line
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map_or(0, |i| i + 1);
        colored.extend_from_slice(&line[..end]);
        if end < line.len() && line.iter().any(|b| !matches!(b, b'+' | b'-' | b' ')) {
            colored.extend_from_slice(b"\x1b[41m");
            colored.extend_from_slice(&line[end..]);
            colored.extend_from_slice(b"\x1b[0m");
        } else {
            colored.extend_from_slice(&line[end..]);
        }
        if !color.is_empty() {
            colored.extend_from_slice(b"\x1b[0m");
        }
    }
    write(&colored, false)
}
