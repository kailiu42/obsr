use obsr_db::source::{
    meta::{FlagSpec, GroupSpec, PersonSpec, RepositoryPathKind, RepositorySpec},
    packages::PackageMetaSpec,
    projects::{LinkRevisionMode, ProjectMetaSpec},
};
use obsr_model::{
    types::{
        Arch, BlockMode, FlagKind, FlagState, GroupTitle, LinkedBuildMode, LocalRole, Login,
        PackageName, ProjectKind, ProjectName, Prp, RebuildMode, RepoName,
    },
    xml::{
        self,
        project::{ReleaseTrigger, VRevMode},
    },
};
use serde::Serialize;

use crate::error::ApiError;

#[derive(Serialize)]
#[serde(rename = "project")]
struct Project<'a> {
    #[serde(rename = "@name")]
    name: &'a ProjectName,
    #[serde(rename = "@kind", skip_serializing_if = "Option::is_none")]
    kind: Option<ProjectKind>,
    #[serde(rename = "$value")]
    children: Vec<Element<'a>>,
}

#[derive(Serialize)]
#[serde(rename = "package")]
struct Package<'a> {
    #[serde(rename = "@name")]
    name: &'a PackageName,
    #[serde(rename = "@project")]
    project: &'a ProjectName,
    #[serde(rename = "$value")]
    children: Vec<Element<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Element<'a> {
    Title(&'a str),
    Description(&'a str),
    Link {
        #[serde(rename = "@project")]
        project: &'a ProjectName,
        #[serde(rename = "@vrevmode", skip_serializing_if = "Option::is_none")]
        vrevmode: Option<VRevMode>,
    },
    Url(&'a str),
    ReleaseName(&'a str),
    Devel {
        #[serde(rename = "@project")]
        project: &'a ProjectName,
        #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
        package: Option<&'a PackageName>,
    },
    Person {
        #[serde(rename = "@userid")]
        user: &'a Login,
        #[serde(rename = "@role")]
        role: LocalRole,
    },
    Group {
        #[serde(rename = "@groupid")]
        title: &'a GroupTitle,
        #[serde(rename = "@role")]
        role: LocalRole,
    },
    Lock(FlagSet<'a>),
    Build(FlagSet<'a>),
    Publish(FlagSet<'a>),
    Debuginfo(FlagSet<'a>),
    UseForBuild(FlagSet<'a>),
    BinaryDownload(FlagSet<'a>),
    SourceAccess(FlagSet<'a>),
    Access(FlagSet<'a>),
    Repository(Repository<'a>),
    BcntSyncTag(&'a str),
}

#[derive(Serialize)]
struct FlagSet<'a> {
    #[serde(rename = "$value")]
    rules: Vec<Rule<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Rule<'a> {
    Enable(Scope<'a>),
    Disable(Scope<'a>),
}

#[derive(Serialize)]
struct Scope<'a> {
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    arch: Option<&'a Arch>,
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    repository: Option<&'a RepoName>,
}

#[derive(Serialize)]
struct Repository<'a> {
    #[serde(rename = "@name")]
    name: &'a RepoName,
    #[serde(rename = "@rebuild", skip_serializing_if = "Option::is_none")]
    rebuild: Option<RebuildMode>,
    #[serde(rename = "@block", skip_serializing_if = "Option::is_none")]
    block: Option<BlockMode>,
    #[serde(rename = "@linkedbuild", skip_serializing_if = "Option::is_none")]
    linked_build: Option<LinkedBuildMode>,
    #[serde(rename = "$value", skip_serializing_if = "Vec::is_empty")]
    children: Vec<RepositoryElement<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum RepositoryElement<'a> {
    Path(RepositoryRef<'a>),
    HostSystem(RepositoryRef<'a>),
    ReleaseTarget {
        #[serde(rename = "@project")]
        project: &'a ProjectName,
        #[serde(rename = "@repository")]
        repository: &'a RepoName,
        #[serde(rename = "@trigger")]
        trigger: ReleaseTrigger,
    },
    Arch(&'a Arch),
}

#[derive(Serialize)]
struct RepositoryRef<'a> {
    #[serde(rename = "@project")]
    project: &'a ProjectName,
    #[serde(rename = "@repository")]
    repository: &'a RepoName,
}

/// Render the canonical project metadata document.
pub(crate) fn project(name: &ProjectName, spec: &ProjectMetaSpec) -> Result<String, ApiError> {
    let fields = &spec.fields;
    let mut children = vec![
        Element::Title(&fields.title),
        Element::Description(&fields.description),
    ];
    children.extend(spec.links.iter().map(|link| Element::Link {
        project: &link.project,
        vrevmode: match link.vrevmode {
            LinkRevisionMode::Standard => None,
            LinkRevisionMode::Unextend => Some(VRevMode::Unextend),
            LinkRevisionMode::Extend => Some(VRevMode::Extend),
        },
    }));
    children.extend(present(fields.url.as_deref()).map(Element::Url));
    children.extend(fields.devel_project.as_ref().map(|project| Element::Devel {
        project,
        package: None,
    }));
    let meta = &spec.children;
    assignments(&mut children, &meta.people, &meta.groups, &meta.flags);

    let mut repositories: Vec<_> = meta.repositories.iter().collect();
    repositories.sort_unstable_by(|left, right| right.name.cmp(&left.name));
    children.extend(repositories.into_iter().map(|repo| {
        let targets = meta
            .release_targets
            .get(&repo.name)
            .map_or(&[][..], Vec::as_slice);
        Element::Repository(Repository::new(repo, targets))
    }));

    xml::to_string(&Project {
        name,
        kind: (fields.kind != ProjectKind::Standard).then_some(fields.kind),
        children,
    })
    .map_err(ApiError::internal)
}

/// Render the canonical package metadata document.
pub(crate) fn package(
    project: &ProjectName,
    name: &PackageName,
    spec: &PackageMetaSpec,
) -> Result<String, ApiError> {
    let fields = &spec.fields;
    let mut children = vec![
        Element::Title(&fields.title),
        Element::Description(&fields.description),
    ];
    children.extend(fields.releasename.as_deref().map(Element::ReleaseName));
    children.extend(fields.devel_package.as_ref().map(|target| Element::Devel {
        project: &target.project,
        package: Some(&target.package),
    }));
    let meta = &spec.children;
    assignments(&mut children, &meta.people, &meta.groups, &meta.flags);
    children.extend(present(fields.url.as_deref()).map(Element::Url));
    children.extend(present(fields.bcntsynctag.as_deref()).map(Element::BcntSyncTag));

    xml::to_string(&Package {
        name,
        project,
        children,
    })
    .map_err(ApiError::internal)
}

pub(super) fn present(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.trim().is_empty())
}

fn assignments<'a>(
    elements: &mut Vec<Element<'a>>,
    people: &'a [PersonSpec],
    groups: &'a [GroupSpec],
    flags: &'a [FlagSpec],
) {
    let mut people: Vec<_> = people.iter().collect();
    people.sort_unstable_by_key(|person| (person.role.as_str(), &person.login));
    elements.extend(people.into_iter().map(|person| Element::Person {
        user: &person.login,
        role: person.role,
    }));

    let mut groups: Vec<_> = groups.iter().collect();
    groups.sort_unstable_by_key(|group| (group.role.as_str(), &group.title));
    elements.extend(groups.into_iter().map(|group| Element::Group {
        title: &group.title,
        role: group.role,
    }));

    for kind in [
        FlagKind::Lock,
        FlagKind::Build,
        FlagKind::Publish,
        FlagKind::Debuginfo,
        FlagKind::UseForBuild,
        FlagKind::BinaryDownload,
        FlagKind::SourceAccess,
        FlagKind::Access,
    ] {
        let rules: Vec<_> = flags
            .iter()
            .filter(|flag| flag.kind == kind)
            .map(|flag| {
                let scope = Scope {
                    arch: flag.arch.as_ref(),
                    repository: flag.repository.as_ref(),
                };
                match flag.state {
                    FlagState::Enable => Rule::Enable(scope),
                    FlagState::Disable => Rule::Disable(scope),
                }
            })
            .collect();
        if rules.is_empty() {
            continue;
        }
        let set = FlagSet { rules };
        elements.push(match kind {
            FlagKind::Lock => Element::Lock(set),
            FlagKind::Build => Element::Build(set),
            FlagKind::Publish => Element::Publish(set),
            FlagKind::Debuginfo => Element::Debuginfo(set),
            FlagKind::UseForBuild => Element::UseForBuild(set),
            FlagKind::BinaryDownload => Element::BinaryDownload(set),
            FlagKind::SourceAccess => Element::SourceAccess(set),
            FlagKind::Access => Element::Access(set),
        });
    }
}

impl<'a> Repository<'a> {
    fn new(spec: &'a RepositorySpec, targets: &'a [Prp]) -> Self {
        let mut children =
            Vec::with_capacity(spec.paths.len() + targets.len() + spec.architectures.len());
        // Upstream calls Path "standard", which sorts ahead of "hostsystem" in DESC order.
        for kind in [RepositoryPathKind::Path, RepositoryPathKind::HostSystem] {
            children.extend(
                spec.paths
                    .iter()
                    .filter(|path| path.kind == kind)
                    .map(|path| {
                        let target = RepositoryRef {
                            project: path.target.project(),
                            repository: path.target.repository(),
                        };
                        match kind {
                            RepositoryPathKind::Path => RepositoryElement::Path(target),
                            RepositoryPathKind::HostSystem => RepositoryElement::HostSystem(target),
                        }
                    }),
            );
        }
        children.extend(
            targets
                .iter()
                .map(|target| RepositoryElement::ReleaseTarget {
                    project: target.project(),
                    repository: target.repository(),
                    trigger: ReleaseTrigger::Manual,
                }),
        );
        children.extend(spec.architectures.iter().map(RepositoryElement::Arch));
        Self {
            name: &spec.name,
            rebuild: spec.rebuild,
            block: spec.block,
            linked_build: spec.linked_build,
            children,
        }
    }
}
