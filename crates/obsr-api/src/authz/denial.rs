use std::borrow::Cow;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use obsr_model::types::{Login, PackageName, ProjectName};

use crate::error::ApiError;

/// Why a policy denied access or could not establish permission.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Denial {
    /// A project is absent or hidden from the subject.
    #[error("Project not found: {0}")]
    UnknownProject(ProjectName),
    /// A package is absent within a visible project.
    #[error("Package not found: {project}/{package}")]
    UnknownPackage {
        /// Requested project name.
        project: ProjectName,
        /// Requested package name.
        package: PackageName,
    },
    /// The subject cannot read protected source.
    #[error("No permission to access source")]
    SourceAccess,
    /// The subject cannot download protected binaries.
    #[error("No permission to download binaries")]
    BinaryDownload,
    /// The account is no longer active.
    #[error("Your account is not active. Talk to your OBS Admin.")]
    InactiveUser,
    /// The action requires an instance administrator.
    #[error("Administrator privileges are required")]
    AdminRequired,
    /// The subject cannot change the project's protection level.
    #[error("No permission to change project protection level")]
    ProjectProtection,
    /// The subject cannot change the package's protection level.
    #[error("admin rights are required to raise the protection level of a package")]
    PackageProtection,
    /// The requested modification is blocked by a lock.
    #[error("The target is locked")]
    Locked,
    /// The subject lacks the required permission.
    #[error("Permission denied")]
    Forbidden,
    /// An attribute replacement is not permitted for at least one type in the batch.
    #[error("Sorry, you are not authorized to create this attrib.")]
    CreateAttribute,
    /// Deleting the named instance is not permitted for this user.
    #[error("User {0} has no permission to change attribute")]
    ChangeAttribute(Login),
    /// PostgreSQL policy data could not be loaded.
    #[error("Internal server error")]
    Unavailable,
}

impl Denial {
    fn code(&self) -> &'static str {
        match self {
            Self::UnknownProject(_) => "unknown_project",
            Self::UnknownPackage { .. } => "unknown_package",
            Self::SourceAccess => "source_access_no_permission",
            Self::BinaryDownload => "download_binary_no_permission",
            Self::InactiveUser => "inactive_user",
            Self::AdminRequired => "admin_required",
            Self::ProjectProtection => "change_project_protection_level",
            Self::PackageProtection => "change_package_protection_level",
            Self::Locked => "locked",
            Self::Forbidden => "permission_denied",
            Self::CreateAttribute => "create_attrib_not_authorized",
            Self::ChangeAttribute(_) => "change_attribute_no_permission",
            Self::Unavailable => "uncaught_exception",
        }
    }

    /// Adapts lock and general denials to an OBS endpoint's operation-specific error.
    /// All other denials retain their standard XML response.
    pub fn operation_response(
        self,
        code: &'static str,
        summary: impl Into<Cow<'static, str>>,
    ) -> Response {
        if matches!(self, Self::Locked | Self::Forbidden) {
            self.count();
            ApiError::new(StatusCode::FORBIDDEN, code, summary).into_response()
        } else {
            self.into_response()
        }
    }

    fn count(&self) {
        metrics::counter!("obsr_api_authz_denials_total", "reason" => self.code()).increment(1);
    }
}

impl From<Denial> for ApiError {
    fn from(denial: Denial) -> Self {
        denial.count();
        let status = match denial {
            Denial::UnknownProject(_) | Denial::UnknownPackage { .. } => StatusCode::NOT_FOUND,
            Denial::Unavailable => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::FORBIDDEN,
        };
        Self::new(status, denial.code(), denial.to_string())
    }
}

impl IntoResponse for Denial {
    fn into_response(self) -> Response {
        ApiError::from(self).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_package_names_the_full_requested_path() {
        let denial = Denial::UnknownPackage {
            project: "home:alice".parse().expect("project"),
            package: "demo".parse().expect("package"),
        };
        assert_eq!(denial.to_string(), "Package not found: home:alice/demo");
    }
}
