//! Apply osc's `diff3` merge while keeping the original file recoverable.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;
use std::process::Command;

use super::WcError;
use super::download;
use crate::diff::is_binary;

pub(super) enum Outcome {
    Clean,
    Conflict,
}

pub(super) fn merge(
    working: &Path,
    mine: &Path,
    older: &Path,
    theirs: &Path,
    display: &Path,
) -> Result<Outcome, WcError> {
    let mut staged = download::stage(working)?;
    let outcome = if binary(mine)? || binary(theirs)? {
        io::copy(&mut File::open(theirs)?, &mut staged)?;
        Outcome::Conflict
    } else {
        diff3(mine, older, theirs, display, staged.as_file().try_clone()?)?
    };
    download::publish(staged, working, None, mine)?;
    Ok(outcome)
}

fn diff3(
    mine: &Path,
    older: &Path,
    theirs: &Path,
    display: &Path,
    stdout: File,
) -> Result<Outcome, WcError> {
    let label = |path: &Path| display.join(path.file_name().unwrap_or_default());
    let result = Command::new("diff3")
        .args(["-m", "-E"])
        .arg("-L")
        .arg(label(mine))
        .arg("-L")
        .arg(older)
        .arg("-L")
        .arg(label(theirs))
        .args([mine, older, theirs])
        .stdout(stdout)
        .status()
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                WcError::Invalid("diff3 is required to merge local and upstream changes".into())
            } else {
                error.into()
            }
        })?;
    match result.code() {
        Some(0) => Ok(Outcome::Clean),
        Some(1) => Ok(Outcome::Conflict),
        Some(code) => Err(WcError::Invalid(format!(
            "diff3 failed with exit code: {code}"
        ))),
        None => Err(WcError::Invalid("diff3 was terminated by a signal".into())),
    }
}

fn binary(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buffer = [0; 4096];
    let len = file.metadata()?.len().min(buffer.len() as u64) as usize;
    file.read_exact(&mut buffer[..len])?;
    Ok(is_binary(&buffer[..len]))
}
