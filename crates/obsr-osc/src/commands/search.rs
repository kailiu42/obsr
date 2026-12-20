use std::borrow::Cow;
use std::env;

use anyhow::Result;
use obsr_osc_core::remote::Remote;
use obsr_osc_core::remote::search::{
    BinaryMatch, BinarySearch, PackageMatch, Principal, ProjectMatch, Role, RoleFilter,
    SearchPredicate, SourceSearch, TextFields, TextMatch,
};
use obsr_osc_core::store::Store;

use crate::args::project;
use crate::context::Context;
use crate::errors::{failure, wrong_args, wrong_options};

#[derive(clap::Args)]
pub(crate) struct SearchArgs {
    /// Search for exact matches (the default).
    #[arg(short, long)]
    exact: bool,
    /// Search for a substring rather than an exact match.
    #[arg(short, long)]
    substring: bool,
    /// Search for projects.
    #[arg(long)]
    project: bool,
    /// Search for source packages.
    #[arg(long)]
    package: bool,
    /// Search in the title.
    #[arg(long)]
    title: bool,
    /// Search in the description.
    #[arg(long)]
    description: bool,
    /// Require a metadata attribute (NAMESPACE:NAME).
    #[arg(short = 'a', long, value_name = "ATTRIBUTE")]
    limit_to_attribute: Option<String>,
    /// Show source package version, revision and srcmd5.
    #[arg(short = 'V', long)]
    version: bool,
    /// Search for a person or group involved in a project or package.
    #[arg(short, long)]
    involved: bool,
    /// Search for a person or group in the bugowner role.
    #[arg(short, long)]
    bugowner: bool,
    /// Search for a person or group in the maintainer role.
    #[arg(short, long)]
    maintainer: bool,
    /// Shorthand for --bugowner --package; defaults to the current user.
    #[arg(short = 'M', long)]
    mine: bool,
    /// Print pipe-separated values without headings.
    #[arg(long)]
    csv: bool,
    /// Search published binary packages.
    #[arg(long)]
    binary: bool,
    /// Require a base project in the repository path (implies --binary).
    #[arg(short = 'B', long, value_name = "PROJECT")]
    baseproject: Option<String>,
    /// Require a binary version or version-release (implies --binary).
    #[arg(long, value_name = "VERSION")]
    binaryversion: Option<String>,
    /// Search term, USER, person:USER, or group:GROUP.
    #[arg(value_name = "TERM")]
    term: Option<String>,
}

pub(crate) async fn run(context: &Context, args: SearchArgs, binary_alias: bool) -> Result<()> {
    let bugowner = args.bugowner || args.mine;
    let has_role_filter = args.involved || bugowner || args.maintainer;
    let attribute = nonempty(args.limit_to_attribute.as_deref());
    let base_project = nonempty(args.baseproject.as_deref());
    let version = nonempty(args.binaryversion.as_deref());
    let binary = binary_alias || args.binary || base_project.is_some() || version.is_some();
    let perl_package = args.term.as_deref().and_then(perl_package);
    let package = args.package || args.mine || perl_package.is_some();
    if args.term.is_none() && !has_role_filter {
        return Err(wrong_args("Too few arguments"));
    }
    if args.exact && args.substring {
        return Err(wrong_options(
            "Sorry, the options '--substring' and '--exact' are mutually exclusive",
        ));
    }
    if has_role_filter && (args.title || args.description) {
        return Err(wrong_options(
            "Sorry, the options '--title' and/or '--description' are mutually exclusive with '-i'/'-b'/'-m'/'-M'",
        ));
    }
    if binary
        && (args.title
            || args.description
            || has_role_filter
            || attribute.is_some()
            || args.project
            || package)
    {
        return Err(wrong_options(
            "binary search cannot filter by title, description, role, attribute, project scope or source package scope",
        ));
    }
    if binary && args.version {
        return Err(wrong_options(
            "'--version' displays source package revisions and cannot be used with binary search",
        ));
    }

    let cwd = env::current_dir()?;
    let working_project;
    let base_project = if base_project == Some(".") {
        working_project = Store::open_unchecked(&cwd)?
            .project()?
            .ok_or_else(|| wrong_args("No working directory"))?;
        Some(working_project.as_str())
    } else {
        base_project
    };
    let host = context.for_remote(&cwd)?;
    let client = context.client(Some(host))?;
    let terminal = context.terminal(host);
    let remote = Remote::new(&client, &host.apiurl)?.with_ui(terminal.as_ref().map(|ui| ui as _));
    let login;
    let term = match perl_package.as_deref().or(args.term.as_deref()) {
        Some(term) => term,
        None => {
            let user = match client.authenticator() {
                Some(auth) => auth.current_login().await?,
                None => None,
            };
            login = user.ok_or_else(|| {
                failure("cannot determine the current user; run 'osc login' or pass a login")
            })?;
            &login
        }
    };
    let matching = if args.substring {
        TextMatch::Substring
    } else {
        TextMatch::Exact
    };
    let output = Output {
        csv: args.csv,
        verbose: context.general().verbose,
        version: args.version,
    };
    if binary {
        let base_project =
            base_project.map(|name| project(name, &context.general().project_separator));
        let predicate = SearchPredicate::binary(BinarySearch {
            name: term,
            matching,
            base_project: base_project.as_deref(),
            version,
        })
        .map_err(|error| wrong_args(error.to_string()))?;
        let hits = Matches::Binaries(remote.search_binaries(&predicate).await?);
        return hits.print(&remote, term, output, false).await;
    }

    let role = has_role_filter.then(|| RoleFilter {
        principal: principal(term),
        role: match (bugowner, args.maintainer) {
            (true, false) => Some(Role::Bugowner),
            (false, true) => Some(Role::Maintainer),
            _ => None,
        },
    });
    let predicate = SearchPredicate::source(SourceSearch {
        term,
        fields: TextFields {
            name: args.project || package,
            title: args.title,
            description: args.description,
        },
        matching,
        role,
        attribute,
    })
    .map_err(|error| wrong_args(error.to_string()))?;
    let label = role.map(role_label);
    let label = label.as_deref().unwrap_or(term);

    match (args.project, package) {
        (true, false) => {
            Matches::Projects(remote.search_projects(&predicate).await?)
                .print(&remote, label, output, false)
                .await
        }
        (false, true) => {
            Matches::Packages(remote.search_packages(&predicate).await?)
                .print(&remote, label, output, false)
                .await
        }
        _ => {
            let projects = Matches::Projects(remote.search_projects(&predicate).await?);
            let packages = Matches::Packages(remote.search_packages(&predicate).await?);
            projects.print(&remote, label, output, true).await?;
            packages.print(&remote, label, output, true).await
        }
    }
}

fn nonempty(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.is_empty())
}

fn perl_package(term: &str) -> Option<String> {
    let name = term.strip_prefix("perl(")?.strip_suffix(')')?;
    let valid_segment =
        |part: &str| !part.is_empty() && part.chars().all(|ch| ch.is_alphanumeric() || ch == '_');
    if !name.split("::").all(valid_segment) {
        return None;
    }
    let mut package = String::with_capacity("perl-".len() + name.len());
    package.push_str("perl");
    for part in name.split("::") {
        package.push('-');
        package.push_str(part);
    }
    Some(package)
}

fn principal(term: &str) -> Principal<'_> {
    match term.split_once(':') {
        Some((kind, tail)) => {
            let name = tail.split_once(':').map_or(tail, |(name, _)| name);
            if kind == "group" {
                Principal::Group(name)
            } else {
                Principal::Person(name)
            }
        }
        None => Principal::Person(term),
    }
}

fn role_label(filter: RoleFilter<'_>) -> String {
    let name = filter.principal.name();
    match filter.role {
        Some(role) => format!("{name} ({role})"),
        None => format!("{name} ({name} ({}))", filter.principal.kind()),
    }
}

#[derive(Clone, Copy)]
struct Output {
    csv: bool,
    verbose: bool,
    version: bool,
}

enum Matches {
    Projects(Vec<ProjectMatch>),
    Packages(Vec<PackageMatch>),
    Binaries(Vec<BinaryMatch>),
}

impl Matches {
    async fn print(
        &self,
        remote: &Remote<'_>,
        label: &str,
        output: Output,
        multiple: bool,
    ) -> Result<()> {
        let (kind, count) = match self {
            Self::Projects(hits) => ("projects", hits.len()),
            Self::Packages(hits) => ("packages", hits.len()),
            Self::Binaries(hits) => ("published/binary/ids", hits.len()),
        };
        if count == 0 {
            println!("No matches found for '{label}' in {kind}");
            return Ok(());
        }

        let binary = matches!(self, Self::Binaries(_));
        let version = output.version && matches!(self, Self::Packages(_));
        let mut headers = vec![Cow::Borrowed("# Project")];
        if !matches!(self, Self::Projects(_)) {
            headers.push(Cow::Borrowed("# Package"));
        }
        if version {
            headers.extend(["# Ver", "Rev", "Srcmd5"].map(Cow::Borrowed));
        }
        if output.verbose {
            if binary {
                headers.extend(
                    ["# Repository", "# Arch", "# Version", "# Release"].map(Cow::Borrowed),
                );
            } else {
                headers.push(Cow::Borrowed("# Title"));
            }
        }
        if binary {
            headers.push(Cow::Borrowed("# filepath"));
        }

        let mut cells = Vec::with_capacity(count * headers.len());
        match self {
            Self::Projects(hits) => {
                for hit in hits {
                    cells.push(Cow::Borrowed(hit.name.as_str()));
                    if output.verbose {
                        cells.push(title(hit.title.as_deref()));
                    }
                }
            }
            Self::Packages(hits) => {
                for hit in hits {
                    cells.extend([hit.project.as_str(), hit.name.as_str()].map(Cow::Borrowed));
                    if version {
                        match remote
                            .search_source_revision(&hit.project, &hit.name)
                            .await?
                        {
                            Some(revision) => {
                                let version = revision
                                    .version
                                    .filter(|text| !text.is_empty() && text != "unknown");
                                cells.push(version.map_or(Cow::Borrowed("-"), Cow::Owned));
                                cells.push(Cow::Owned(revision.rev.to_string()));
                                cells.push(Cow::Owned(revision.srcmd5.into()));
                            }
                            None => cells.extend(["-", "-", "-"].map(Cow::Borrowed)),
                        }
                    }
                    if output.verbose {
                        cells.push(title(hit.title.as_deref()));
                    }
                }
            }
            Self::Binaries(hits) => {
                for hit in hits {
                    cells.extend(
                        [hit.project.as_str(), hit.package.as_deref().unwrap_or("-")]
                            .map(Cow::Borrowed),
                    );
                    if output.verbose {
                        cells.extend(
                            [&hit.repository, &hit.arch, &hit.version, &hit.release].map(|cell| {
                                Cow::Borrowed(nonempty(cell.as_deref()).unwrap_or("-"))
                            }),
                        );
                    }
                    cells.push(Cow::Borrowed(hit.filepath.as_str()));
                }
            }
        }

        if !output.csv {
            if multiple {
                println!("{:#<68}", "");
            }
            println!("matches for '{label}' in {kind}:\n");
        }
        print_table(&headers, &cells, output.csv);
        Ok(())
    }
}

fn title(value: Option<&str>) -> Cow<'_, str> {
    let title = value.unwrap_or_default().trim();
    if let Some((index, ch)) = title.char_indices().nth(60) {
        let prefix = &title[..index + ch.len_utf8()];
        Cow::Owned(format!("{prefix}..."))
    } else {
        Cow::Borrowed(title)
    }
}

fn print_table(headers: &[Cow<'_, str>], cells: &[Cow<'_, str>], csv: bool) {
    let (columns, last) = (headers.len(), headers.len() - 1);
    let mut rows: Vec<_> = cells.chunks_exact(columns).collect();
    rows.sort_by(|a, b| a[0].cmp(&b[0]).then_with(|| a.get(1).cmp(&b.get(1))));

    let mut widths = Vec::new();
    if !csv {
        widths.extend(headers[..last].iter().map(|cell| cell.chars().count()));
        for row in &rows {
            for (width, cell) in widths.iter_mut().zip(*row) {
                *width = (*width).max(cell.chars().count());
            }
        }
    }
    let mut line = String::new();
    for row in (!csv).then_some(headers).into_iter().chain(rows) {
        for (column, cell) in row.iter().enumerate() {
            line.push_str(cell);
            if column != last {
                if csv {
                    line.push('|');
                } else {
                    line.extend(std::iter::repeat_n(
                        ' ',
                        widths[column] + 2 - cell.chars().count(),
                    ));
                }
            }
        }
        println!("{line}");
        line.clear();
    }
}
