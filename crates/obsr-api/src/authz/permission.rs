use obsr_model::types::{GlobalRole, LocalRole};

use super::facts::SubjectFacts;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Permission {
    Access,
    SourceAccess,
    DownloadBinaries,
    CreateProject,
    ChangeProject,
    CreatePackage,
    ChangePackage,
}

const ROLE_PERMISSIONS: &[(LocalRole, &[Permission])] = &[
    (
        LocalRole::Maintainer,
        &[
            Permission::CreateProject,
            Permission::ChangeProject,
            Permission::CreatePackage,
            Permission::ChangePackage,
        ],
    ),
    (
        LocalRole::Reader,
        &[Permission::Access, Permission::SourceAccess],
    ),
    (LocalRole::Downloader, &[Permission::DownloadBinaries]),
    (LocalRole::Bugowner, &[]),
    (LocalRole::Reviewer, &[]),
];

pub(super) fn role_allows(role: LocalRole, permission: Permission) -> bool {
    ROLE_PERMISSIONS.iter().any(|(assigned_role, permissions)| {
        *assigned_role == role && permissions.contains(&permission)
    })
}

pub(super) fn is_admin(subject: &SubjectFacts) -> bool {
    subject.global_roles.contains(&GlobalRole::Admin)
}
