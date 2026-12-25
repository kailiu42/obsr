// SPDX-License-Identifier: GPL-2.0-only
use std::{env, io};

use obsr_model::yocto::{YoctoBuildOutput, YoctoFetchOutput, YoctoPlanOutput, YoctoResolveOutput};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reader = io::stdin().lock();
    match env::args().nth(1).as_deref() {
        Some("resolve") => {
            serde_json::from_reader::<_, YoctoResolveOutput>(reader)?;
        }
        Some("plan") => {
            serde_json::from_reader::<_, YoctoPlanOutput>(reader)?;
        }
        Some("fetch") => {
            serde_json::from_reader::<_, YoctoFetchOutput>(reader)?;
        }
        Some("build") => {
            serde_json::from_reader::<_, YoctoBuildOutput>(reader)?;
        }
        _ => return Err("expected a runner mode".into()),
    }
    Ok(())
}
