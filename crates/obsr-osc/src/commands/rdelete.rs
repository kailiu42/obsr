use std::env;
use std::io::{self, Write};
use std::path::Path;

use anyhow::Result;
use obsr_model::types::{PackageName, ProjectName};
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::source::SourceDelete;
use obsr_osc_core::wc::WcError;
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::args::{
    ArgOptions, ProjectPackage, ProjectPackageOptions, ValueError, ensure_no_remaining_args,
    pop_project_package_from_args, project,
};
use crate::context::Context;
use crate::errors::{failure, wrong_args};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(value_name = "PROJECT [PACKAGE]", num_args = 1..=2)]
    target: Vec<String>,
    /// Allow deletion of a project that still contains packages.
    #[arg(short, long)]
    recursive: bool,
    /// Ask the server to ignore dependencies on the target.
    #[arg(short, long)]
    force: bool,
    /// Log message for the deletion.
    #[arg(short, long, value_name = "TEXT")]
    message: Option<String>,
}

pub(crate) async fn run(context: &Context, args: Args, project_only: bool) -> Result<()> {
    let cwd = env::current_dir()?;
    let target = Target::parse(
        &args.target,
        project_only,
        &context.general().project_separator,
        &cwd,
    )?;
    let uses_store = args
        .target
        .iter()
        .flat_map(|name| name.split('/'))
        .any(|part| part == ".");
    let host = if uses_store {
        context.for_working_copy(&cwd)?
    } else {
        context.for_remote(&cwd)?
    };
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));

    target.confirm().await?;
    if target.package.is_none()
        && !args.recursive
        && !remote.source_project_is_empty(&target.project).await?
    {
        return Err(failure(format!(
            "Project '{}' contains packages. Use --recursive to delete it and its packages.",
            target.project
        )));
    }

    let mut options = SourceDelete::default();
    options.force = args.force;
    options.message = args.message.as_deref();
    remote
        .delete_source(&target.project, target.package.as_ref(), options)
        .await?;
    Ok(())
}

#[derive(Debug)]
struct Target {
    project: ProjectName,
    package: Option<PackageName>,
}

impl Target {
    fn parse(args: &[String], project_only: bool, separator: &str, cwd: &Path) -> Result<Self> {
        let package_given = args.len() > 1 || args.first().is_some_and(|name| name.contains('/'));
        if project_only && package_given {
            return Err(wrong_args("deleteprj accepts only a project"));
        }
        let mut remaining = args;
        let ProjectPackage {
            project: name,
            package,
        } = pop_project_package_from_args(
            &mut remaining,
            ProjectPackageOptions {
                package: ArgOptions {
                    optional: !package_given,
                    default: None,
                },
                require_working_copy_for_package: true,
                ..Default::default()
            },
            cwd,
        )
        .map_err(|error| {
            if error.is::<ValueError>()
                || matches!(
                    error.downcast_ref::<WcError>(),
                    Some(WcError::NotWorkingCopy { .. })
                )
            {
                wrong_args(error.to_string())
            } else {
                error
            }
        })?;
        ensure_no_remaining_args(remaining)?;
        let name = name
            .filter(|name| !name.is_empty())
            .ok_or_else(|| wrong_args("Project argument is empty"))?;
        let project = project(&name, separator)
            .parse::<ProjectName>()
            .map_err(|error| wrong_args(error.to_string()))?;
        let package = package
            .as_deref()
            .map(str::parse::<PackageName>)
            .transpose()
            .map_err(|error| wrong_args(error.to_string()))?;
        Ok(Self { project, package })
    }

    async fn confirm(&self) -> Result<()> {
        {
            let mut prompt = io::stderr().lock();
            if let Some(package) = &self.package {
                write!(
                    prompt,
                    "Delete package '{}/{package}'? [y/N] ",
                    self.project
                )?;
            } else {
                write!(prompt, "Delete project '{}'? [y/N] ", self.project)?;
            }
            prompt.flush()?;
        }
        let mut answer = String::new();
        BufReader::new(tokio::io::stdin())
            .read_line(&mut answer)
            .await?;
        writeln!(io::stderr().lock())?;
        if !answer.ends_with('\n') || !is_affirmative(answer.trim()) {
            return Err(failure("Deletion cancelled."));
        }
        Ok(())
    }
}

fn is_affirmative(answer: &str) -> bool {
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_explicit_unresolved_package_cannot_become_a_project_deletion() {
        let cwd = tempfile::tempdir().expect("empty working directory");
        for input in [["P", "."].as_slice(), &["P/"], &["P", ""], &["/K"]] {
            let args: Vec<_> = input.iter().map(ToString::to_string).collect();
            let error =
                Target::parse(&args, false, ":", cwd.path()).expect_err("reject unsafe target");
            assert_eq!(
                error
                    .downcast_ref::<crate::errors::CliError>()
                    .map(|error| error.code),
                Some(2)
            );
        }
    }
}
