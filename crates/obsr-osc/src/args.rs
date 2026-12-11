use std::borrow::Cow;
use std::fmt;
use std::path::Path;

use anyhow::Result;
use obsr_osc_core::store::{Store, StoreError};
use obsr_osc_core::wc::WcError;

use crate::errors::wrong_args;

pub(crate) fn slash_split(args: &[String]) -> Vec<&str> {
    args.iter()
        .flat_map(|arg| {
            let trimmed = arg.trim_matches('/');
            trimmed
                .split('/')
                .filter(move |part| !part.is_empty() || trimmed.is_empty())
        })
        .collect()
}

pub(crate) fn project<'a>(input: &'a str, directory_separator: &str) -> Cow<'a, str> {
    if !matches!(directory_separator, "" | ":") && input.contains(directory_separator) {
        Cow::Owned(input.replace(directory_separator, ":"))
    } else {
        Cow::Borrowed(input)
    }
}

pub(crate) fn revision(value: &str) -> Result<(Option<&str>, Option<&str>)> {
    fn parse(part: &str) -> Option<Option<&str>> {
        match part {
            "" | "latest" => Some(None),
            part if part.bytes().all(|byte| byte.is_ascii_digit())
                || (part.chars().count() == 32 && part.chars().all(char::is_alphanumeric)) =>
            {
                Some(Some(part))
            }
            _ => None,
        }
    }
    let (start, end) = value.split_once(':').unwrap_or((value, ""));
    parse(start)
        .zip(parse(end))
        .ok_or_else(|| anyhow::anyhow!("Invalid revision value: {value}"))
}

/// Default and requiredness of one positional argument.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ArgOptions<'a> {
    pub(crate) optional: bool,
    pub(crate) default: Option<&'a str>,
}

impl ArgOptions<'_> {
    pub(crate) const OPTIONAL: Self = Self {
        optional: true,
        default: None,
    };
}

/// Rules for reading a source or target project and package.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ProjectPackageOptions<'a> {
    pub(crate) project: ArgOptions<'a>,
    pub(crate) package: ArgOptions<'a>,
    /// Reject package `.` outside a checkout even when the package can be omitted.
    pub(crate) require_working_copy_for_package: bool,
}

impl ProjectPackageOptions<'_> {
    pub(crate) const WORKING_COPY: Self = Self {
        project: ArgOptions {
            optional: false,
            default: Some("."),
        },
        package: ArgOptions {
            optional: false,
            default: Some("."),
        },
        require_working_copy_for_package: false,
    };

    fn any_optional(self) -> bool {
        self.project.optional || self.package.optional
    }
}

/// Rules for reading a build repository and architecture.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RepositoryArchOptions<'a> {
    pub(crate) repository: ArgOptions<'a>,
    pub(crate) arch: ArgOptions<'a>,
}

/// A source or target project and package, possibly read from local metadata.
#[derive(Debug)]
pub(crate) struct ProjectPackage<'a> {
    pub(crate) project: Option<Cow<'a, str>>,
    pub(crate) package: Option<Cow<'a, str>>,
}

/// A build repository and architecture.
#[derive(Debug)]
pub(crate) struct RepositoryArch<'a> {
    pub(crate) repository: Option<&'a str>,
    pub(crate) arch: Option<&'a str>,
}

/// An omitted required positional or malformed slash-separated positional.
#[derive(Debug)]
pub(crate) enum ValueError {
    Missing(&'static str),
    Pattern {
        first: &'static str,
        second: &'static str,
        value: String,
    },
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(f, "Please specify a {name}"),
            Self::Pattern {
                first,
                second,
                value,
            } => write!(
                f,
                "Argument doesn't match the '<{first}>/<{second}>' pattern: {value}"
            ),
        }
    }
}

impl std::error::Error for ValueError {}

fn pop_front<'a>(args: &mut &'a [String]) -> Option<&'a str> {
    let (head, tail) = args.split_first()?;
    *args = tail;
    Some(head)
}

fn pop_pair<'a>(
    args: &mut &'a [String],
    (first_name, first): (&'static str, ArgOptions<'a>),
    (second_name, second): (&'static str, ArgOptions<'a>),
) -> Result<(Option<&'a str>, Option<&'a str>), ValueError> {
    let explicit_first = pop_front(args);
    let first_value = explicit_first.or(first.default);
    if first_value.is_none() && !first.optional {
        return Err(ValueError::Missing(first_name));
    }
    if let Some(value) = first_value
        && let Some((left, right)) = value.split_once('/')
    {
        if right.contains('/') {
            return Err(ValueError::Pattern {
                first: first_name,
                second: second_name,
                value: value.to_owned(),
            });
        }
        return Ok((Some(left), Some(right)));
    }

    let second_default = if explicit_first.is_none() {
        second.default
    } else {
        None
    };
    let second_value = pop_front(args).or(second_default);
    if second_value.is_none() && !(first.optional || second.optional) {
        return Err(ValueError::Missing(second_name));
    }
    Ok((first_value, second_value))
}

fn pop_project_package<'a>(
    args: &mut &'a [String],
    options: ProjectPackageOptions<'a>,
) -> Result<(Option<&'a str>, Option<&'a str>), ValueError> {
    pop_pair(
        args,
        ("project", options.project),
        ("package", options.package),
    )
}

/// Consumes project and package positionals, resolving each `.` at the supplied cwd.
///
/// # Errors
///
/// Returns a syntax error or an error resolving a name from the working copy.
pub(crate) fn pop_project_package_from_args<'a>(
    args: &mut &'a [String],
    options: ProjectPackageOptions<'a>,
    cwd: &Path,
) -> Result<ProjectPackage<'a>> {
    let (project, package) = pop_project_package(args, options)?;
    let (project, store) = if project == Some(".") {
        match working_copy(cwd) {
            Ok(store) => (store.project()?.map(Cow::Owned), Some(store)),
            Err(WcError::NotWorkingCopy { .. }) if options.project.optional => (None, None),
            Err(error) => return Err(error.into()),
        }
    } else {
        (project.map(Cow::Borrowed), None)
    };
    let package = if package == Some(".") {
        let package = match store.as_ref() {
            Some(store) => working_copy_package(store, cwd),
            None => match working_copy(cwd) {
                Ok(store) => working_copy_package(&store, cwd),
                Err(error) if options.require_working_copy_for_package => return Err(error.into()),
                Err(error) => Err(error),
            },
        };
        match package {
            Ok(package) => Some(Cow::Owned(package)),
            Err(WcError::NotWorkingCopy { .. }) if options.package.optional => None,
            Err(WcError::NotWorkingCopy { .. })
                if store.is_none() && options.package.default == Some(".") =>
            {
                return Err(ValueError::Missing("package").into());
            }
            Err(error) => return Err(error.into()),
        }
    } else {
        package.map(Cow::Borrowed)
    };
    Ok(ProjectPackage { project, package })
}

fn working_copy(cwd: &Path) -> Result<Store, WcError> {
    match Store::open(cwd) {
        Ok(store) if store.scmurl()?.is_some() => Err(WcError::Scm),
        Ok(store) => Ok(store),
        Err(StoreError::NoWorkingCopy { .. }) if cwd.join(".git").exists() => Err(WcError::Scm),
        Err(StoreError::NoWorkingCopy { .. }) => Err(WcError::NotWorkingCopy {
            path: cwd.to_owned(),
            expected: "a working copy",
        }),
        Err(error) => Err(error.into()),
    }
}

fn working_copy_package(store: &Store, cwd: &Path) -> Result<String, WcError> {
    store.package()?.ok_or_else(|| WcError::NotWorkingCopy {
        path: cwd.to_owned(),
        expected: "an OBS SCM working copy of a package",
    })
}

/// Consumes repository and architecture positionals without consulting the working copy.
///
/// # Errors
///
/// Returns a syntax error if a required positional is missing or a pair is malformed.
pub(crate) fn pop_repository_arch_from_args<'a>(
    args: &mut &'a [String],
    options: RepositoryArchOptions<'a>,
) -> Result<RepositoryArch<'a>, ValueError> {
    let (repository, arch) = pop_pair(
        args,
        ("repository", options.repository),
        ("arch", options.arch),
    )?;
    Ok(RepositoryArch { repository, arch })
}

/// Consumes a source and build target, retrying with a working-copy source as appropriate.
///
/// # Errors
///
/// Returns a syntax error or an error resolving a name from the working copy.
pub(crate) fn pop_project_package_repository_arch_from_args<'a>(
    args: &mut &'a [String],
    source: ProjectPackageOptions<'a>,
    mut build: RepositoryArchOptions<'a>,
    cwd: &Path,
) -> Result<(ProjectPackage<'a>, RepositoryArch<'a>)> {
    if source.any_optional() {
        build.repository.optional = true;
        build.arch.optional = true;
    }
    pop_with_source(args, source, cwd, |args| {
        Ok(pop_repository_arch_from_args(args, build)?)
    })
}

/// Consumes source and target pairs, retrying with a working-copy source as appropriate.
///
/// # Errors
///
/// Returns a syntax error or an error resolving a name from the working copy.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "used by deferred source-to-target commands")
)]
pub(crate) fn pop_project_package_targetproject_targetpackage_from_args<'a>(
    args: &mut &'a [String],
    source: ProjectPackageOptions<'a>,
    mut target: ProjectPackageOptions<'a>,
    cwd: &Path,
) -> Result<(ProjectPackage<'a>, ProjectPackage<'a>)> {
    if source.any_optional() {
        target.project.optional = true;
        target.package.optional = true;
    }
    pop_with_source(args, source, cwd, |args| {
        pop_project_package_from_args(args, target, cwd)
    })
}

fn pop_with_source<'a, T>(
    args: &mut &'a [String],
    source: ProjectPackageOptions<'a>,
    cwd: &Path,
    pop_target: impl Fn(&mut &'a [String]) -> Result<T>,
) -> Result<(ProjectPackage<'a>, T)> {
    let original = *args;
    let mut try_working_copy =
        source.project.default == Some(".") || source.package.default == Some(".");
    let explicit = pop_project_package_from_args(args, source, cwd).and_then(|source| {
        try_working_copy &= args.is_empty();
        let target = pop_target(args)?;
        Ok((source, target))
    });
    match explicit {
        Err(error) if try_working_copy && error.downcast_ref::<ValueError>().is_some() => {
            // The positionals may all belong to the target. Restore the original cursor.
            *args = original;
            let source = pop_project_package_from_args(
                &mut &[][..],
                ProjectPackageOptions::WORKING_COPY,
                cwd,
            )?;
            Ok((source, pop_target(args)?))
        }
        result => result,
    }
}

/// Preserves syntax diagnostics for commands whose positionals are all omittable.
///
/// # Errors
///
/// Returns a syntax error on a malformed pair or leftover argument.
pub(crate) fn check_project_package_repository_arch_syntax(mut args: &[String]) -> Result<()> {
    pop_project_package(
        &mut args,
        ProjectPackageOptions {
            project: ArgOptions::OPTIONAL,
            package: ArgOptions::OPTIONAL,
            ..Default::default()
        },
    )?;
    pop_repository_arch_from_args(
        &mut args,
        RepositoryArchOptions {
            repository: ArgOptions::OPTIONAL,
            arch: ArgOptions::OPTIONAL,
        },
    )?;
    ensure_no_remaining_args(args)
}

/// Returns a wrong-arguments error if there are unconsumed positionals.
pub(crate) fn ensure_no_remaining_args(args: &[String]) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(wrong_args(format!("Unexpected args: {}", args.join(" "))))
    }
}

#[cfg(test)]
mod tests;
