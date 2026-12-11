//! Additional protection-level checks for already authorized metadata writes.

use obsr_db::{config::Configuration, source::meta::FlagSpec};
use obsr_model::types::{FlagKind, FlagState};

use super::{Denial, Subject, flags::FlagRules, permission};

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
        || newly_source_disabled(current, proposed)
    {
        return Err(Denial::ProjectProtection);
    }
    Ok(())
}

/// Checks that a package metadata replacement may change access protection.
///
/// Pass `None` as `current` for a new package.
///
/// # Errors
///
/// Denies adding protection to an existing package as a non-admin.
pub fn check_package_meta(
    subject: &Subject,
    current: Option<&[FlagSpec]>,
    proposed: &[FlagSpec],
) -> Result<(), Denial> {
    let user = subject.authenticated_facts()?;
    let Some(current) = current.filter(|_| !permission::is_admin(user)) else {
        return Ok(());
    };
    if (!FlagRules(current).hidden() && FlagRules(proposed).hidden())
        || newly_source_disabled(current, proposed)
    {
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

fn newly_source_disabled(current: &[FlagSpec], proposed: &[FlagSpec]) -> bool {
    !FlagRules(current).source_protected()
        && proposed.iter().any(|rule| {
            rule.kind == FlagKind::SourceAccess
                && rule.state == FlagState::Disable
                && !current.contains(rule)
        })
}
