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
    if binary(mine)? || binary(theirs)? {
        download::copy(theirs, working, None)?;
        return Ok(Outcome::Conflict);
    }

    let staged = download::stage(working)?;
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
        .stdout(staged.as_file().try_clone()?)
        .status()
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                WcError::Invalid("diff3 is required to merge local and upstream changes".into())
            } else {
                error.into()
            }
        })?;
    let outcome = match result.code() {
        Some(0) => Outcome::Clean,
        Some(1) => Outcome::Conflict,
        Some(code) => {
            return Err(WcError::Invalid(format!(
                "diff3 failed with exit code: {code}"
            )));
        }
        None => return Err(WcError::Invalid("diff3 was terminated by a signal".into())),
    };
    download::publish(staged, working, None)?;
    Ok(outcome)
}

fn binary(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buffer = [0; 4096];
    let len = file.metadata()?.len().min(buffer.len() as u64) as usize;
    file.read_exact(&mut buffer[..len])?;
    Ok(is_binary(&buffer[..len]))
}
