use obsr_db::source::{attributes::Scope, meta_revisions::MetaOwner};
use obsr_model::types::{PackageName, ProjectName};
use obsr_model::xml::attribute::Attributes;

/// Authorization for a specific write and its target.
#[derive(Debug)]
#[must_use]
pub struct Authorized<Op> {
    target: Op,
}

impl<Op> Authorized<Op> {
    pub(super) fn new(target: Op) -> Self {
        Self { target }
    }

    /// Returns the exact target that a write must use.
    pub fn target(&self) -> &Op {
        &self.target
    }
}

/// Target of an authorized project creation.
#[derive(Debug, PartialEq, Eq)]
pub struct CreateProject {
    /// Name of the project to create.
    pub name: ProjectName,
}

/// Target of an authorized project modification.
#[derive(Debug, PartialEq, Eq)]
pub struct ModifyProject {
    /// ID of the existing project.
    pub id: i64,
    /// Name of the existing project.
    pub name: ProjectName,
}

/// Target of an authorized project signing-key deletion.
#[derive(Debug, PartialEq, Eq)]
pub struct DeleteProjectKey {
    /// ID of the project whose key is to be deleted.
    pub id: i64,
    /// Name of the project whose key is to be deleted.
    pub name: ProjectName,
}

/// Target of an authorized package creation.
#[derive(Debug, PartialEq, Eq)]
pub struct CreatePackage {
    /// ID of the existing project in which to create the package.
    pub project_id: i64,
    /// Name of that project.
    pub project: ProjectName,
    /// Name of the package to create.
    pub package: PackageName,
}

/// Target of an authorized package modification.
#[derive(Debug, PartialEq, Eq)]
pub struct ModifyPackage {
    /// ID of the existing package.
    pub id: i64,
    /// ID of the existing project containing the package.
    pub project_id: i64,
    /// Name of that project.
    pub project: ProjectName,
    /// Name of the existing package.
    pub package: PackageName,
}

/// The owner and immutable batch authorized for replacement.
#[derive(Debug)]
pub(crate) struct ReplaceAttributes<'a> {
    pub(crate) owner: MetaOwner,
    pub(crate) batch: &'a Attributes,
}

/// The exact instance authorized for deletion.
#[derive(Debug)]
pub(crate) struct DeleteAttribute<'a> {
    pub(crate) scope: Scope,
    pub(crate) namespace: &'a str,
    pub(crate) name: &'a str,
}
