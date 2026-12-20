use std::collections::HashSet;
use std::env;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use obsr_model::types::MultibuildName;
use obsr_model::xml::WireValue;
use obsr_model::xml::directory::DirectoryItem;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::build::{LogTarget, validate_binary_name};
use obsr_osc_core::remote::source::base_package;
use obsr_osc_core::util::fnmatch;
use tokio::fs;

use super::results::{normalize_project, resolve_flavors};
use crate::context::Context;
use crate::errors::wrong_args;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(value_name = "PROJECT [PACKAGE] REPOSITORY ARCH [BINARY]", num_args = 0..)]
    target: Vec<String>,
    /// Directory to download the binaries to.
    #[arg(short = 'd', long, value_name = "DIR", default_value = "binaries")]
    destdir: PathBuf,
    /// Download binaries from the specified multibuild flavor.
    #[arg(short = 'M', long = "multibuild-package", value_name = "FLAVOR")]
    flavors: Vec<String>,
    /// Also download source packages.
    #[arg(long)]
    sources: bool,
    /// Also download debuginfo and debugsource packages.
    #[arg(long)]
    debuginfo: bool,
}

pub(crate) async fn run(context: &Context, args: Args) -> Result<()> {
    let (project, package, repository, arch, binary) = match args.target.as_slice() {
        [project, repository, arch] => (project, None, repository, arch, None),
        [project, package, repository, arch] => (project, Some(package), repository, arch, None),
        [project, package, repository, arch, binary] => (
            project,
            Some(package),
            repository,
            arch,
            Some(binary.as_str()),
        ),
        _ => {
            return Err(wrong_args(
                "expected PROJECT [PACKAGE] REPOSITORY ARCH [BINARY]",
            ));
        }
    };
    if let Some(binary) = binary {
        validate_binary_name(binary).map_err(|error| wrong_args(error.to_string()))?;
    }
    if [project, repository, arch]
        .into_iter()
        .any(String::is_empty)
        || package.is_some_and(String::is_empty)
    {
        return Err(wrong_args("build target arguments must not be empty"));
    }

    let project = normalize_project(context, project);
    let cwd = env::current_dir()?;
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let download = Download {
        project: &project,
        repository,
        arch,
        destination: &args.destdir,
        filter: BinaryFilter {
            exact: binary,
            sources: args.sources,
            debuginfo: args.debuginfo,
        },
        quiet: context.general().quiet,
        package_subdirs: package.is_none(),
    };
    if !download.destination.is_dir() {
        fs::create_dir_all(download.destination)
            .await
            .with_context(|| format!("creating directory {}", download.destination.display()))?;
        if !download.quiet {
            println!("Creating directory \"{}\"", download.destination.display());
        }
    }

    if let Some(package) = package {
        if args.flavors.is_empty() {
            return download.package(&remote, package).await;
        }
        let package = base_package(package);
        for flavor in resolve_flavors(&remote, &project, package, args.flavors).await? {
            if flavor.is_empty() {
                download.package(&remote, package).await?;
            } else {
                let name = MultibuildName::try_from(format!("{package}:{flavor}"))?;
                download.package(&remote, name.as_str()).await?;
            }
        }
    } else {
        let listing = remote.list_packages(&project, false, false).await?;
        let mut sources = HashSet::new();
        for item in listing.items {
            let DirectoryItem::Entry(entry) = item else {
                continue;
            };
            let package =
                MultibuildName::try_from(entry.name.context("package entry has no name")?)?;
            if args.flavors.is_empty() {
                download.package(&remote, package.as_str()).await?;
            } else {
                sources.insert(String::from(package));
            }
        }
        // Source listings only contain base packages. Resolve -M against the
        // selected build target, excluding stale or unrelated build results.
        if !sources.is_empty() {
            let builds = remote.build_packages(&project, repository, arch).await?;
            for item in builds.items {
                let DirectoryItem::Entry(entry) = item else {
                    continue;
                };
                let package =
                    MultibuildName::try_from(entry.name.context("build entry has no name")?)?;
                let name = package.as_str();
                let (base, flavor) = name.split_once(':').unwrap_or((name, ""));
                if sources.contains(base)
                    && args.flavors.iter().any(|pattern| fnmatch(pattern, flavor))
                {
                    download.package(&remote, name).await?;
                }
            }
        }
    }
    Ok(())
}

struct Download<'a> {
    project: &'a str,
    repository: &'a str,
    arch: &'a str,
    destination: &'a Path,
    filter: BinaryFilter<'a>,
    quiet: bool,
    package_subdirs: bool,
}

impl Download<'_> {
    async fn package(&self, remote: &Remote<'_>, package: &str) -> Result<()> {
        let target = LogTarget {
            project: self.project,
            repository: self.repository,
            arch: self.arch,
            package,
        };
        let listing = remote
            .binary_list(self.project, self.repository, self.arch, Some(package))
            .await?;
        if listing.binaries.is_empty() && !self.quiet {
            eprintln!(
                "no binaries found: Either the package {package} \
                 does not exist or no binaries have been built."
            );
        }
        let mut package_dir: Option<PathBuf> = None;
        for binary in listing.binaries {
            let name = binary.filename.as_str();
            if !self.filter.includes(name) {
                continue;
            }
            validate_binary_name(name)?;
            // Separate repeated logs and metadata, not installable packages.
            let directory =
                if self.package_subdirs && (name.starts_with('_') || name.ends_with(".log")) {
                    match &mut package_dir {
                        Some(path) => path.as_path(),
                        slot @ None => {
                            let path = self.destination.join(package);
                            create_package_directory(&path).await.with_context(|| {
                                format!("creating directory {}", path.display())
                            })?;
                            slot.insert(path).as_path()
                        }
                    }
                } else {
                    self.destination
                };
            let destination = directory.join(name);
            let size = match binary.size {
                Some(WireValue::Value(size)) => Some(size),
                _ => None,
            };
            if !self.quiet {
                eprintln!("{name}");
            }
            remote
                .download_binary(target, name, &destination, size)
                .await
                .with_context(|| format!("downloading {name} to {}", destination.display()))?;
        }
        Ok(())
    }
}

async fn create_package_directory(path: &Path) -> Result<()> {
    match fs::create_dir(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            // Do not follow a symlink in an automatically chosen package directory.
            ensure!(
                fs::symlink_metadata(path).await?.is_dir(),
                "not a directory"
            );
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

#[derive(Default)]
struct BinaryFilter<'a> {
    exact: Option<&'a str>,
    sources: bool,
    debuginfo: bool,
}

impl BinaryFilter<'_> {
    fn includes(&self, name: &str) -> bool {
        if let Some(exact) = self.exact {
            return name == exact;
        }
        (self.sources || !name.ends_with(".src.rpm") && !name.ends_with(".sdeb"))
            && (self.debuginfo || !name.contains("-debuginfo-") && !name.contains("-debugsource-"))
    }
}

#[cfg(test)]
mod tests {
    use super::BinaryFilter;

    #[test]
    fn source_and_debug_filters_can_be_enabled_independently_or_overridden_by_exact_selection() {
        let default = BinaryFilter::default();
        let sources = BinaryFilter {
            sources: true,
            ..BinaryFilter::default()
        };
        let debuginfo = BinaryFilter {
            debuginfo: true,
            ..BinaryFilter::default()
        };
        for (name, is_source) in [
            ("pkg-1.src.rpm", true),
            ("pkg_1.sdeb", true),
            ("pkg-debuginfo-1.rpm", false),
            ("pkg-debugsource-1.rpm", false),
        ] {
            let exact = BinaryFilter {
                exact: Some(name),
                ..BinaryFilter::default()
            };
            assert!(!default.includes(name), "{name}");
            assert_eq!(sources.includes(name), is_source, "{name}");
            assert_eq!(debuginfo.includes(name), !is_source, "{name}");
            assert!(exact.includes(name), "{name}");
            assert!(!exact.includes("pkg-1.rpm"), "{name}");
        }
        assert!(default.includes("pkg_1.deb"));
    }
}
