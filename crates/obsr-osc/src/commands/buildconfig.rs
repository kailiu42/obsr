use std::env;
use std::io::{self, Write as _};

use anyhow::Result;
use obsr_osc_core::remote::Remote;

use super::results::project_name;
use crate::args::slash_split;
use crate::context::Context;
use crate::errors::wrong_args;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// [PROJECT] REPOSITORY or PROJECT PACKAGE REPOSITORY ARCH.
    #[arg(value_name = "TARGET", num_args = 1..=4)]
    target: Vec<String>,
}

pub(crate) async fn run(ctx: &Context, args: Args) -> Result<()> {
    let target = slash_split(&args.target);
    let (project, repository) = coordinates(&target)?;
    let cwd = env::current_dir()?;
    let host = if project == "." {
        ctx.for_working_copy(&cwd)?
    } else {
        ctx.for_remote(&cwd)?
    };
    let project = project_name(ctx, &cwd, "buildconfig", project)?;
    let client = ctx.client(Some(host))?;
    let terminal = ctx.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let config = remote.build_config(&project, repository).await?;
    io::stdout().lock().write_all(&config)?;
    Ok(())
}

fn coordinates<'a>(target: &[&'a str]) -> Result<(&'a str, &'a str)> {
    if target.contains(&"") {
        return Err(wrong_args("Build target components must not be empty"));
    }
    match target {
        [repository] => Ok((".", repository)),
        // The configuration applies to the whole repository.
        [project, repository] | [project, _, repository, _] => Ok((project, repository)),
        _ => Err(wrong_args(
            "Expected [PROJECT] REPOSITORY or PROJECT PACKAGE REPOSITORY ARCH",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::coordinates;

    #[test]
    fn incomplete_build_coordinates_are_not_a_repository() {
        assert!(coordinates(&["P", "K", "R"]).is_err());
        assert!(coordinates(&["P", "K", "", "A"]).is_err());
    }
}
