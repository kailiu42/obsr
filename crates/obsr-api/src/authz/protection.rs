//! Additional protection-level checks for already authorized metadata writes.

use obsr_db::{config::Configuration, source::meta::FlagSpec};
use obsr_model::types::{FlagKind, FlagState};

use super::{
    Denial, Subject,
    flags::{self, FlagRules},
    permission,
};

/// Checks that a project metadata replacement may change access protection.
///
/// Pass `None` as `current` for a new project.
///
/// # Errors
///
/// Denies non-admin protection changes restricted by instance policy.
pub fn check_project_meta(
    subject: &Subject,
    current: Option<&[FlagSpec]>,
    proposed: &[FlagSpec],
    settings: &Configuration,
) -> Result<(), Denial> {
    check_project_meta_with_default(subject, current, proposed, settings.default_access_disabled)
}

pub(super) fn check_project_meta_with_default(
    subject: &Subject,
    current: Option<&[FlagSpec]>,
    proposed: &[FlagSpec],
    default_access_disabled: bool,
) -> Result<(), Denial> {
    let user = subject.authenticated_facts()?;
    let Some(current) = current.filter(|_| !permission::is_admin(user)) else {
        return Ok(());
    };
    let old_hidden = FlagRules(current).hidden();
    let new_hidden = FlagRules(proposed).hidden();
    if (!old_hidden && new_hidden)
        || (old_hidden && !new_hidden && default_access_disabled)
        || (!FlagRules(current).source_protected() && adds_source_disable(current, proposed))
    {
        return Err(Denial::ProjectProtection);
    }
    Ok(())
}

/// Current flags for an existing package and its immediate project.
#[derive(Debug, Clone, Copy)]
pub struct ExistingPackage<'a> {
    /// Flags currently stored on the package.
    pub flags: &'a [FlagSpec],
    /// Flags currently stored on the package's direct project.
    pub project_flags: &'a [FlagSpec],
}

/// Checks whether package metadata may add a `sourceaccess` disable rule.
///
/// Pass `None` as `current` for a new package. For an existing package, read
/// both flag sets in the write transaction after authorizing the modification,
/// rather than reusing facts cached at the start of the request.
///
/// Unlike OBS, a proposed `enable` rule does not exempt a new `disable` rule
/// from this check. Resubmitting an existing scoped `disable` rule is allowed
/// because it does not add a restriction.
///
/// # Errors
///
/// Denies unauthenticated subjects and non-admins adding a `sourceaccess`
/// disable rule to an existing package without effective unscoped protection.
pub fn check_package_meta(
    subject: &Subject,
    current: Option<ExistingPackage<'_>>,
    proposed: &[FlagSpec],
) -> Result<(), Denial> {
    let user = subject.authenticated_facts()?;
    let Some(current) = current.filter(|_| !permission::is_admin(user)) else {
        return Ok(());
    };
    let source_access = flags::inherited(
        FlagRules(current.flags),
        FlagRules(current.project_flags),
        FlagKind::SourceAccess,
        None,
        None,
    );
    if source_access == FlagState::Enable && adds_source_disable(current.flags, proposed) {
        return Err(Denial::PackageProtection);
    }
    Ok(())
}

/// Checks that the project `set_flag` command may enable an access flag.
///
/// # Errors
///
/// Denies enabling access or source access from a disabled state as a non-admin.
pub fn check_set_flag(
    subject: &Subject,
    current: &[FlagSpec],
    proposed: &FlagSpec,
) -> Result<(), Denial> {
    let user = subject.authenticated_facts()?;
    if proposed.state == FlagState::Enable
        && matches!(proposed.kind, FlagKind::Access | FlagKind::SourceAccess)
        && !permission::is_admin(user)
        && FlagRules(current).effective(
            proposed.kind,
            proposed.repository.as_ref(),
            proposed.arch.as_ref(),
        ) == FlagState::Disable
    {
        return Err(Denial::ProjectProtection);
    }
    Ok(())
}

fn adds_source_disable(current: &[FlagSpec], proposed: &[FlagSpec]) -> bool {
    proposed.iter().any(|rule| {
        rule.kind == FlagKind::SourceAccess
            && rule.state == FlagState::Disable
            && !current.contains(rule)
    })
}
