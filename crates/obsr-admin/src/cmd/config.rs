//! Configuration maintenance entry point (RFC-0001 §16; OBSR-4).

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::{CommandFactory, error::ErrorKind};
use obsr_config::{Component, EnvSource, FileSource, LoadOptions, SecretFiles, check, schema};

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: ConfigCommand,
}

#[derive(clap::Subcommand)]
enum ConfigCommand {
    /// Export configuration JSON Schema.
    Schema {
        /// Select a component (repeatable); omit to export all components.
        #[arg(long)]
        component: Vec<Component>,
        /// Write <component>.schema.json files here; required for multiple or all components.
        #[arg(long, value_name = "DIR")]
        out_dir: Option<PathBuf>,
    },
    /// Validate effective configuration without starting a service.
    Validate {
        /// Component whose configuration should be validated.
        #[arg(long)]
        component: Component,
        /// Load this YAML file instead of /etc/obsr/<component>.yaml.
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// Ignore OBSR__ environment overrides.
        #[arg(long)]
        no_env: bool,
        /// Validate secret paths without reading the files.
        #[arg(long)]
        skip_secret_files: bool,
    },
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    match args.command {
        ConfigCommand::Schema { component, out_dir } => {
            export_schema(&component, out_dir.as_deref())
        }
        ConfigCommand::Validate {
            component,
            file,
            no_env,
            skip_secret_files,
        } => {
            let options = LoadOptions {
                file: file.map_or(FileSource::Default, FileSource::Path),
                env: if no_env {
                    EnvSource::None
                } else {
                    EnvSource::Process
                },
                secret_files: if skip_secret_files {
                    SecretFiles::PathOnly
                } else {
                    SecretFiles::Read
                },
            };
            // Report the redacted display form even when main formats the error as Debug.
            check(component, &options).map_err(anyhow::Error::msg)
        }
    }
}

fn export_schema(requested: &[Component], out_dir: Option<&Path>) -> anyhow::Result<()> {
    let mut components = Component::ALL
        .into_iter()
        .filter(|component| requested.is_empty() || requested.contains(component));

    let Some(dir) = out_dir else {
        let Some(component) = components.next().filter(|_| components.next().is_none()) else {
            missing_output_dir();
        };
        return write_schema(io::stdout().lock(), component).context("writing schema to stdout");
    };

    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    for component in components {
        let path = dir.join(format!("{component}.schema.json"));
        let file = File::create(&path).with_context(|| format!("creating {}", path.display()))?;
        write_schema(BufWriter::new(file), component)
            .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

fn missing_output_dir() -> ! {
    let mut cli = crate::Cli::command();
    cli.build();
    cli.find_subcommand_mut("config")
        .and_then(|config| config.find_subcommand_mut("schema"))
        .expect("obsr-admin defines config schema")
        .error(
            ErrorKind::MissingRequiredArgument,
            "--out-dir is required unless exactly one component is selected",
        )
        .exit()
}

fn write_schema(mut writer: impl Write, component: Component) -> anyhow::Result<()> {
    serde_json::to_writer_pretty(&mut writer, &schema(component))?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}
