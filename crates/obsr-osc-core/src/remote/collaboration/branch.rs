//! Create or reuse a source branch on a single OBS origin.

use std::io;

use obsr_model::types::{PackageName, ProjectName};
use obsr_model::xml::ApiStatus;
use obsr_model::xml::status::StatusItem;
use reqwest::Method;

use crate::api::{ApiClient, ApiError, QueryValue, RequestBody};
use crate::remote::Remote;
use crate::remote::source::base_package;

/// How the server should resolve a branch whose source is not a direct package.
#[derive(Debug, Default, Clone, Copy)]
pub enum BranchSourceMode {
    /// Use the normal source resolution rules.
    #[default]
    Normal,
    /// Allow a missing source; retry as a new instance if the server returns `not_missing`.
    AllowMissing,
    /// Create a new instance in the requested source project.
    NewInstance,
}

/// How to handle an explicit `double_branch_package` error.
#[derive(Debug, Default, Clone, Copy)]
pub enum ExistingBranch {
    /// Return the conflict to the caller.
    #[default]
    Reject,
    /// Return the existing target so it can be checked out.
    Reuse,
}

/// Options for a source package branch.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct BranchOptions<'a> {
    /// Source revision to branch.
    pub revision: Option<&'a str>,
    /// Revision of the source link target.
    pub link_revision: Option<&'a str>,
    /// Override the target project the server would choose.
    pub target_project: Option<&'a str>,
    /// Override the target package name the server would choose.
    pub target_package: Option<&'a str>,
    /// Do not follow the source package's development location.
    pub ignore_devel: bool,
    /// Inherit repositories even if the target project already exists.
    pub add_repositories: bool,
    /// Optional block strategy when adding repositories.
    pub repositories_block: Option<&'a str>,
    /// Optional rebuild strategy when adding repositories.
    pub repositories_rebuild: Option<&'a str>,
    /// Create a hidden target project.
    pub no_access: bool,
    /// Overwrite an existing branch.
    pub force: bool,
    /// Select the behavior for missing or inherited source packages.
    pub source_mode: BranchSourceMode,
    /// Select whether an existing branch may be reused.
    pub existing: ExistingBranch,
    /// Commit comment.
    pub comment: Option<&'a str>,
}

/// A source or target package identity reported by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchPackage {
    /// Project that contains the package.
    pub project: ProjectName,
    /// Package name within the project.
    pub package: PackageName,
}

/// Result of asking the server to branch one source package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchOutcome {
    /// The server created the branch, resolving source and target locations.
    Created {
        /// Actual source, after server-side development and update-project resolution.
        source: BranchPackage,
        /// Actual target, including any default project or package name.
        target: BranchPackage,
    },
    /// An explicitly reported existing branch, with no mutation performed.
    Existing(BranchPackage),
}

impl Remote<'_> {
    /// Branch the base source package, leaving source resolution and target defaults to OBS.
    ///
    /// # Errors
    ///
    /// Returns request failures and invalid branch responses.
    pub async fn branch_package(
        &self,
        project: &str,
        package: &str,
        options: &BranchOptions<'_>,
    ) -> Result<BranchOutcome, ApiError> {
        use QueryValue::{Bool, Text};

        let package = base_package(package);
        let path = ["source", project, package];
        let mut query = vec![("cmd", Text("branch"))];
        for (key, enabled) in [
            ("ignoredevel", options.ignore_devel),
            ("add_repositories", options.add_repositories),
            ("noaccess", options.no_access),
            ("force", options.force),
        ] {
            if enabled {
                query.push((key, Bool(true)));
            }
        }
        for (key, value) in [
            ("rev", options.revision),
            ("linkrev", options.link_revision),
            ("target_project", options.target_project),
            ("target_package", options.target_package.map(base_package)),
            ("add_repositories_block", options.repositories_block),
            ("add_repositories_rebuild", options.repositories_rebuild),
            ("comment", options.comment),
        ] {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                query.push((key, Text(value)));
            }
        }
        match options.source_mode {
            BranchSourceMode::Normal => {}
            BranchSourceMode::AllowMissing => query.push(("missingok", Bool(true))),
            BranchSourceMode::NewInstance => query.push(("newinstance", Bool(true))),
        }
        let response = self
            .send(Method::POST, &path, &query, RequestBody::Empty)
            .await;
        let response = match response {
            Err(error)
                if matches!(options.source_mode, BranchSourceMode::AllowMissing)
                    && has_status_code(&error, "not_missing") =>
            {
                query.pop();
                query.push(("newinstance", Bool(true)));
                self.send(Method::POST, &path, &query, RequestBody::Empty)
                    .await
            }
            response => response,
        };

        match response {
            Ok(response) => branch_result(ApiClient::decode_xml(response).await?),
            Err(error) => {
                if matches!(options.existing, ExistingBranch::Reuse)
                    && let Some(target) = existing_target(&error)
                {
                    return Ok(BranchOutcome::Existing(target));
                }
                Err(error)
            }
        }
    }
}

fn has_status_code(error: &ApiError, expected: &str) -> bool {
    match error {
        ApiError::Http {
            status: Some(status),
            ..
        } => status.code == expected,
        _ => error.error_code() == Some(expected),
    }
}

fn existing_target(error: &ApiError) -> Option<BranchPackage> {
    if !has_status_code(error, "double_branch_package") {
        return None;
    }
    let (project, package) = error
        .summary()?
        .trim()
        .strip_prefix("branch target package already exists: ")?
        .split_once('/')?;
    Some(BranchPackage {
        project: project.parse().ok()?,
        package: package.parse().ok()?,
    })
}

fn branch_result(status: ApiStatus) -> Result<BranchOutcome, ApiError> {
    if status.code != "ok" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected branch status {:?}", status.code),
        )
        .into());
    }
    let (mut source_project, mut source_package, mut target_project, mut target_package) =
        (None, None, None, None);
    for item in status.items {
        let StatusItem::Data(data) = item else {
            continue;
        };
        let field = match data.name.as_str() {
            "project" | "source_project" | "sourceproject" => &mut source_project,
            "package" | "source_package" | "sourcepackage" => &mut source_package,
            "target_project" | "targetproject" => &mut target_project,
            "target_package" | "targetpackage" => &mut target_package,
            _ => continue,
        };
        field.get_or_insert(data.value);
    }
    Ok(BranchOutcome::Created {
        source: response_package(source_project, source_package, "source")?,
        target: response_package(target_project, target_package, "target")?,
    })
}

fn response_package(
    project: Option<String>,
    package: Option<String>,
    role: &str,
) -> Result<BranchPackage, ApiError> {
    let (Some(project), Some(package)) = (project, package) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("branch response is missing the {role} project or package"),
        )
        .into());
    };
    let invalid_name = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    Ok(BranchPackage {
        project: project.try_into().map_err(invalid_name)?,
        package: package.try_into().map_err(invalid_name)?,
    })
}
