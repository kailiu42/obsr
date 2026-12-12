mod architecture;
mod ci_changes;
mod verify_plan;

use std::{env, ffi::OsStr};

use anyhow::{Result, bail};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    let option = args.next();
    match (
        command.as_deref().map(OsStr::as_encoded_bytes),
        option.as_deref().map(OsStr::as_encoded_bytes),
        args.next(),
    ) {
        (Some(b"check-arch"), None, None) => {
            architecture::check()?;
            println!("Workspace architecture checks passed.");
        }
        (Some(b"verify-plan"), Some(b"--json"), None) => verify_plan::print()?,
        (Some(b"ci-changes"), None, None) => ci_changes::print()?,
        _ => bail!(
            "usage: cargo xtask check-arch | cargo xtask verify-plan --json | cargo xtask ci-changes"
        ),
    }
    Ok(())
}
