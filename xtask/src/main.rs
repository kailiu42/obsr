mod architecture;

use std::{env, ffi::OsStr};

use anyhow::{Result, bail};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    if args.next().as_deref() != Some(OsStr::new("check-arch")) || args.next().is_some() {
        bail!("usage: cargo xtask check-arch");
    }

    architecture::check()?;
    println!("Workspace architecture checks passed.");
    Ok(())
}
