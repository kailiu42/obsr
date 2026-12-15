use obsr_db::{
    config::Configuration,
    source::meta::{GroupSpec, PersonSpec},
};
use obsr_model::types::{Arch, FlagKind, FlagState, LocalRole, PackageName, ProjectName, RepoName};

use super::{
    Denial, Subject,
    authorized::{
        Authorized, CreatePackage, CreateProject, DeleteProjectKey, ModifyPackage, ModifyProject,
    },
    facts::{PackageFacts, ProjectFacts, SubjectFacts},
    flags::{self, FlagRules},
    permission::{self, Permission},
};

/// Whether to enforce project and package locks for a modification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Reject modifications to a locked object, even for an administrator.
    Enforce,
    /// Skip the lock check for an unlock command.
    Ignore,
}

/// A visible project and the facts needed to authorize operations on it.
#[derive(Debug)]
pub struct ProjectScope<'subject> {
    subject: &'subject Subject,
    chain: Vec<ProjectFacts>,
}

impl<'subject> ProjectScope<'subject> {
    /// The facade has already verified visibility and placed the target first in `chain`.
    pub(super) fn new(subject: &'subject Subject, chain: Vec<ProjectFacts>) -> Self {
        Self { subject, chain }
    }

    /// Authorizes a modification to this project.
    ///
    /// # Errors
    ///
    /// Denies inactive or unauthorized subjects and modifications blocked by a lock.
    pub fn modify(&self, lock: LockMode) -> Result<Authorized<ModifyProject>, Denial> {
        let user = self.subject.authenticated_facts()?;
        let project = self.project();
        self.check_lock(lock)?;
        self.require(user, Permission::ChangeProject)?;
        Ok(Authorized::new(ModifyProject {
            id: project.id,
            name: project.name.clone(),
        }))
    }

    /// Authorizes deleting this project's signing key, regardless of its own lock.
    ///
    /// # Errors
    ///
    /// Denies inactive or anonymous subjects and non-admins who cannot modify
    /// any visible, unlocked ancestor.
    pub fn delete_signing_key(&self) -> Result<Authorized<DeleteProjectKey>, Denial> {
        let user = self.subject.authenticated_facts()?;
        let permitted = permission::is_admin(user)
            || self.chain.iter().enumerate().skip(1).any(|(i, ancestor)| {
                visible(self.subject, ancestor)
                    && !FlagRules(&ancestor.flags).locked()
                    && allows(user, Permission::ChangeProject, &self.chain[i..], None)
            });
        if !permitted {
            return Err(Denial::Forbidden);
        }
        let project = self.project();
        Ok(Authorized::new(DeleteProjectKey {
            id: project.id,
            name: project.name.clone(),
        }))
    }

    /// Authorizes creation of a named package in this project.
    ///
    /// # Errors
    ///
    /// Denies inactive or unauthorized subjects and writes to a locked project.
    pub fn create_package(
        &self,
        package: &PackageName,
    ) -> Result<Authorized<CreatePackage>, Denial> {
        self.check_create_package()?;
        let project = self.project();
        Ok(Authorized::new(CreatePackage {
            project_id: project.id,
            project: project.name.clone(),
            package: package.clone(),
        }))
    }

    pub(crate) fn check_create_package(&self) -> Result<(), Denial> {
        let user = self.subject.authenticated_facts()?;
        self.check_lock(LockMode::Enforce)?;
        self.require(user, Permission::CreatePackage)?;
        self.require(user, Permission::ChangeProject)
    }

    pub(crate) fn can_create_subproject(&self) -> bool {
        self.subject
            .authenticated_facts()
            .is_ok_and(|user| allows(user, Permission::CreateProject, &self.chain, None))
    }

    /// Authorizes a download using only the project's binary-download rules.
    ///
    /// # Errors
    ///
    /// Denies inactive subjects and downloads disallowed by the applicable rule.
    pub fn download_binaries(
        &self,
        repo: Option<&RepoName>,
        arch: Option<&Arch>,
    ) -> Result<(), Denial> {
        let user = self.subject.active_facts()?;
        if self.flag(FlagKind::BinaryDownload, repo, arch) == FlagState::Enable
            || user
                .is_some_and(|user| allows(user, Permission::DownloadBinaries, &self.chain, None))
        {
            Ok(())
        } else {
            Err(Denial::BinaryDownload)
        }
    }

    /// Direct uploads have no package roles or flags to inherit.
    pub(crate) fn can_read_uploaded_sources(&self) -> Result<bool, Denial> {
        let user = self.subject.active_facts()?;
        Ok(!self.rules().source_protected()
            || user.is_some_and(|user| allows(user, Permission::SourceAccess, &self.chain, None)))
    }

    /// Resolves a flag within this project's own rules, then uses its default.
    #[must_use]
    pub fn flag(&self, kind: FlagKind, repo: Option<&RepoName>, arch: Option<&Arch>) -> FlagState {
        self.rules().effective(kind, repo, arch)
    }

    fn project(&self) -> &ProjectFacts {
        &self.chain[0]
    }

    /// Stable identity of the visible project for scoped repository queries.
    pub(crate) fn id(&self) -> i64 {
        self.project().id
    }

    fn rules(&self) -> FlagRules<'_> {
        FlagRules(&self.project().flags)
    }

    /// Whether the project's rules block edits regardless of the caller's roles.
    pub(crate) fn locked(&self) -> bool {
        self.rules().locked()
    }

    fn check_lock(&self, lock: LockMode) -> Result<(), Denial> {
        if lock == LockMode::Enforce && self.locked() {
            return Err(Denial::Locked);
        }
        Ok(())
    }

    fn require(&self, user: &SubjectFacts, permission: Permission) -> Result<(), Denial> {
        if allows(user, permission, &self.chain, None) {
            Ok(())
        } else {
            Err(Denial::Forbidden)
        }
    }
}

/// An existing package in a visible project, with inherited project facts.
#[derive(Debug)]
pub struct PackageScope<'subject> {
    project: ProjectScope<'subject>,
    package: PackageFacts,
}

impl<'subject> PackageScope<'subject> {
    pub(super) fn new(
        subject: &'subject Subject,
        chain: Vec<ProjectFacts>,
        package: PackageFacts,
    ) -> Self {
        Self::from_project(ProjectScope::new(subject, chain), package)
    }

    pub(super) fn from_project(project: ProjectScope<'subject>, package: PackageFacts) -> Self {
        Self { project, package }
    }

    /// Reuse the owning project's policy facts for project-only checks.
    pub(crate) fn project(&self) -> &ProjectScope<'subject> {
        &self.project
    }

    /// Stable identity of the package whose policy was checked.
    pub(crate) fn id(&self) -> i64 {
        self.package.id
    }

    /// Authorizes reading this package's sources.
    ///
    /// # Errors
    ///
    /// Denies inactive subjects and reads of protected sources without access.
    pub fn source_access(&self) -> Result<(), Denial> {
        let user = self.project.subject.active_facts()?;
        let protected = self.rules().source_protected() || self.project.rules().source_protected();
        if !protected
            || user.is_some_and(|user| {
                allows(
                    user,
                    Permission::SourceAccess,
                    &self.project.chain,
                    Some(&self.package),
                )
            })
        {
            Ok(())
        } else {
            Err(Denial::SourceAccess)
        }
    }

    /// Authorizes a modification to this package.
    ///
    /// # Errors
    ///
    /// Denies inactive or unauthorized subjects and modifications blocked by either lock.
    pub fn modify(&self, lock: LockMode) -> Result<Authorized<ModifyPackage>, Denial> {
        let user = self.project.subject.authenticated_facts()?;
        self.project.check_lock(lock)?;
        if lock == LockMode::Enforce && self.rules().locked() {
            return Err(Denial::Locked);
        }
        if !allows(
            user,
            Permission::ChangePackage,
            &self.project.chain,
            Some(&self.package),
        ) {
            return Err(Denial::Forbidden);
        }
        let project = self.project.project();
        Ok(Authorized::new(ModifyPackage {
            id: self.package.id,
            project_id: project.id,
            project: project.name.clone(),
            package: self.package.name.clone(),
        }))
    }

    /// Resolves the most specific package rule before consulting project rules.
    #[must_use]
    pub fn flag(&self, kind: FlagKind, repo: Option<&RepoName>, arch: Option<&Arch>) -> FlagState {
        flags::inherited(self.rules(), self.project.rules(), kind, repo, arch)
    }

    fn rules(&self) -> FlagRules<'_> {
        FlagRules(&self.package.flags)
    }
}

impl Subject {
    /// Requires an active administrator.
    ///
    /// # Errors
    ///
    /// Returns an inactive-user or admin-required denial.
    pub fn require_admin(&self) -> Result<(), Denial> {
        if self.active_facts()?.is_some_and(permission::is_admin) {
            Ok(())
        } else {
            Err(Denial::AdminRequired)
        }
    }

    fn active_facts(&self) -> Result<Option<&SubjectFacts>, Denial> {
        match self.facts.as_deref() {
            Some(user) if user.suspended => Err(Denial::InactiveUser),
            facts => Ok(facts),
        }
    }

    pub(super) fn authenticated_facts(&self) -> Result<&SubjectFacts, Denial> {
        self.active_facts()?.ok_or(Denial::Forbidden)
    }
}

pub(super) fn visible(subject: &Subject, project: &ProjectFacts) -> bool {
    if !FlagRules(&project.flags).hidden() {
        return true;
    }

    // Package roles, ancestor roles, and the home rule deliberately do not apply.
    subject.active_facts().ok().flatten().is_some_and(|user| {
        permission::is_admin(user) || any_role(user, &project.people, &project.groups, |_| true)
    })
}

pub(super) fn create_project(
    subject: &Subject,
    project: &ProjectName,
    ancestors: &[ProjectFacts],
    settings: &Configuration,
) -> Result<Authorized<CreateProject>, Denial> {
    create_project_with_home_setting(
        subject,
        project,
        ancestors,
        settings.allow_user_to_create_home_project,
    )
}

pub(super) fn create_project_with_home_setting(
    subject: &Subject,
    project: &ProjectName,
    ancestors: &[ProjectFacts],
    allow_home_creation: bool,
) -> Result<Authorized<CreateProject>, Denial> {
    let user = subject.authenticated_facts()?;
    // The first existing ancestor is the permission target; its own ancestors can grant roles.
    if (allow_home_creation && home(user, project))
        || allows(user, Permission::CreateProject, ancestors, None)
    {
        Ok(Authorized::new(CreateProject {
            name: project.clone(),
        }))
    } else {
        Err(Denial::Forbidden)
    }
}

fn home(user: &SubjectFacts, project: &ProjectName) -> bool {
    let Some(owner_and_suffix) = project.as_str().strip_prefix("home:") else {
        return false;
    };
    let owner = owner_and_suffix
        .split_once(':')
        .map_or(owner_and_suffix, |(owner, _)| owner);
    user.login.as_str() == owner
}

fn allows(
    user: &SubjectFacts,
    permission: Permission,
    chain: &[ProjectFacts],
    package: Option<&PackageFacts>,
) -> bool {
    let grants = |role| permission::role_allows(role, permission);
    permission::is_admin(user)
        || package.is_some_and(|p| any_role(user, &p.people, &p.groups, grants))
        || chain
            .iter()
            .any(|p| home(user, &p.name) || any_role(user, &p.people, &p.groups, grants))
}

fn any_role(
    user: &SubjectFacts,
    people: &[PersonSpec],
    groups: &[GroupSpec],
    grants: impl Fn(LocalRole) -> bool,
) -> bool {
    people
        .iter()
        .any(|person| person.login == user.login && grants(person.role))
        || groups
            .iter()
            .any(|group| grants(group.role) && user.groups.contains(&group.title))
}
