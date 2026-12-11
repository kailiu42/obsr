use std::error::Error;
use std::fmt::{self, Display, Formatter};

/// An OBS expansion diagnostic, including supporting details about failed providers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExpandProblem {
    /// The expander was constructed with another pool.
    DifferentPool,
    /// The pool's provider index has not been prepared.
    UnpreparedPool,
    /// No package provides the dependency.
    NoProvider {
        /// Dependency expression.
        dependency: String,
        /// Package which requires the dependency, if not requested directly.
        required_by: Option<String>,
    },
    /// All providers are excluded by conflicts or obsoletes.
    ConflictingProviders {
        /// Dependency expression.
        dependency: String,
        /// Package which requires the dependency, if not requested directly.
        required_by: Option<String>,
    },
    /// Multiple viable providers remain after applying all preference rules.
    Choice {
        /// Dependency expression.
        dependency: String,
        /// Package which requires the dependency, if not requested directly.
        required_by: Option<String>,
        /// Alphabetically ordered candidate package names.
        providers: Vec<String>,
    },
    /// A malformed dependency expression.
    BadDependency {
        /// Original dependency expression.
        dependency: String,
        /// Package containing the expression, if not from the request.
        package: Option<String>,
    },
    /// A rich conflict is true regardless of the selected packages.
    AlwaysConflicts {
        /// Dependency expression.
        dependency: String,
        /// Package declaring the conflict, if not requested directly.
        package: Option<String>,
    },
    /// A versioned dependency failed, but this other version is provided.
    ProvidedVersion {
        /// Version offered by a provider.
        version: String,
        /// Name of a provider offering a versioned alias rather than its own version.
        provider: Option<String>,
    },
    /// A package or the job rules conflict with another package.
    Conflict {
        /// Package declaring the conflict, if not from the request.
        package: Option<String>,
        /// Conflicting package.
        other: String,
        /// Whether the package is excluded by obsoletion rather than by a conflict.
        obsolete: bool,
        /// Whether this detail explains rejection of a provider.
        provider: bool,
    },
    /// A package is excluded by the request or by a selected package.
    Blocked {
        /// Excluded package.
        package: String,
        /// Package declaring the conflict, if not from the request.
        by: Option<String>,
        /// Whether the package is excluded by obsoletion rather than by a conflict.
        obsolete: bool,
        /// Whether this detail explains rejection of a provider.
        provider: bool,
    },
    /// A provider would make a rich requirement of a selected package fail.
    ProviderBreaksRequirement {
        /// Rejected provider.
        provider: String,
        /// Dependency the provider would break.
        dependency: String,
        /// Package with the unsatisfiable requirement.
        required_by: String,
    },
}

impl Display for ExpandProblem {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DifferentPool => f.write_str("expander belongs to a different pool"),
            Self::UnpreparedPool => f.write_str("pool provider index has not been prepared"),
            Self::NoProvider {
                dependency,
                required_by,
            } => {
                write!(f, "nothing provides {dependency}")?;
                needed_by(f, required_by.as_deref())
            }
            Self::ConflictingProviders {
                dependency,
                required_by,
            } => {
                write!(f, "conflict for providers of {dependency}")?;
                needed_by(f, required_by.as_deref())
            }
            Self::Choice {
                dependency,
                required_by,
                providers,
            } => {
                write!(f, "have choice for {dependency}")?;
                needed_by(f, required_by.as_deref())?;
                f.write_str(":")?;
                for provider in providers {
                    write!(f, " {provider}")?;
                }
                Ok(())
            }
            Self::BadDependency {
                dependency,
                package,
            } => {
                write!(f, "cannot parse dependency {dependency}")?;
                if let Some(package) = package {
                    write!(f, " from {package}")?;
                }
                Ok(())
            }
            Self::AlwaysConflicts {
                dependency,
                package,
            } => match package {
                Some(package) => write!(f, "{package} conflicts with always true {dependency}"),
                None => write!(f, "conflict with always true {dependency}"),
            },
            Self::ProvidedVersion { version, provider } => {
                write!(f, "(got version {version}")?;
                if let Some(provider) = provider {
                    write!(f, " provided by {provider}")?;
                }
                f.write_str(")")
            }
            Self::Conflict {
                package,
                other,
                obsolete,
                provider,
            } => describe_provider(f, *provider, |f| {
                if let Some(package) = package {
                    write!(f, "{package} ")?;
                }
                if *obsolete {
                    write!(f, "obsoletes {other}")
                } else {
                    write!(f, "conflicts with {other}")
                }
            }),
            Self::Blocked {
                package,
                by,
                obsolete,
                provider,
            } => describe_provider(f, *provider, |f| match by {
                Some(by) if *obsolete => write!(f, "{package} is obsoleted by {by}"),
                Some(by) => write!(f, "{package} is in conflict with {by}"),
                None => write!(f, "{package} is in conflict"),
            }),
            Self::ProviderBreaksRequirement {
                provider,
                dependency,
                required_by,
            } => write!(
                f,
                "(provider {provider} conflicts with {dependency} needed by {required_by})"
            ),
        }
    }
}

impl Error for ExpandProblem {}

fn needed_by(f: &mut Formatter<'_>, package: Option<&str>) -> fmt::Result {
    if let Some(package) = package {
        write!(f, " needed by {package}")?;
    }
    Ok(())
}

fn describe_provider(
    f: &mut Formatter<'_>,
    provider: bool,
    description: impl FnOnce(&mut Formatter<'_>) -> fmt::Result,
) -> fmt::Result {
    if provider {
        f.write_str("(provider ")?;
    }
    description(f)?;
    if provider {
        f.write_str(")")?;
    }
    Ok(())
}
