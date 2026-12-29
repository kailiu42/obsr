use axum::response::Response;
use obsr_db::search::query::{Details, Flag, Repository, Role, SearchPage, SearchRow};
use obsr_model::search::Resource;
use serde::{
    Serialize, Serializer,
    ser::{Error as _, SerializeSeq},
};

use crate::{error::ApiError, xml};

/// Renders the authorized page without expanding its metadata through other endpoints.
pub(super) fn collection(
    resource: Resource,
    complete: bool,
    page: SearchPage,
) -> Result<Response, ApiError> {
    let published = matches!(
        resource,
        Resource::PublishedBinary | Resource::PublishedPattern | Resource::PublishedRepoInfo
    );
    let wire = Collection {
        matches: page.matches,
        limited: (published && page.limited).then_some(true),
        items: Items {
            resource,
            complete,
            rows: &page.rows,
        },
    };
    if published {
        xml::backend_response(&wire)
    } else {
        xml::response(&wire)
    }
}

#[derive(Serialize)]
#[serde(rename = "collection")]
struct Collection<'a> {
    #[serde(rename = "@matches")]
    matches: i64,
    #[serde(rename = "@limited", skip_serializing_if = "Option::is_none")]
    limited: Option<bool>,
    #[serde(rename = "$value", skip_serializing_if = "Items::is_empty")]
    items: Items<'a>,
}

struct Items<'a> {
    resource: Resource,
    complete: bool,
    rows: &'a [SearchRow],
}

impl Items<'_> {
    fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

impl Serialize for Items<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.rows.len()))?;
        for row in self.rows {
            let entry =
                Entry::from_row(self.resource, self.complete, row).map_err(S::Error::custom)?;
            sequence.serialize_element(&entry)?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Entry<'a> {
    Project(Meta<'a>),
    Package(Meta<'a>),
    Repository {
        #[serde(rename = "@project")]
        project: &'a str,
        #[serde(rename = "@name")]
        name: &'a str,
    },
    Person {
        login: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        realname: Option<&'a str>,
    },
    Issue {
        name: &'a str,
        tracker: &'a str,
    },
    Channel {
        #[serde(rename = "@project")]
        project: &'a str,
        #[serde(rename = "@package")]
        package: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        binary: Option<ChannelBinary<'a>>,
    },
    #[serde(rename = "binary")]
    PublishedBinary(PublishedBinary<'a>),
    Pattern(Pattern<'a>),
    RepoInfo(RepositoryRef<'a>),
    #[serde(rename = "binary")]
    ReleasedBinary(ReleasedBinary<'a>),
}

impl<'a> Entry<'a> {
    fn from_row(
        resource: Resource,
        complete: bool,
        row: &'a SearchRow,
    ) -> Result<Self, &'static str> {
        let name = row.name.as_str();
        let project = || row.project.as_deref().ok_or("search row has no project");
        let entry =
            match (resource, &row.details) {
                (Resource::Project, _) if !complete => Self::Project(Meta {
                    name,
                    ..Meta::default()
                }),
                (Resource::Package, _) if !complete => Self::Package(Meta {
                    name,
                    project: Some(project()?),
                    ..Meta::default()
                }),
                (
                    Resource::Project,
                    Details::Project {
                        kind,
                        title,
                        description,
                        url,
                        devel_project,
                        links,
                        repositories,
                        roles,
                        flags,
                    },
                ) => {
                    let mut children =
                        vec![MetaChild::Title(title), MetaChild::Description(description)];
                    children.extend(links.iter().map(|link| MetaChild::Link {
                        project: &link.project,
                        vrevmode: (link.vrevmode != "standard").then_some(link.vrevmode.as_str()),
                    }));
                    children.extend(present(url).map(MetaChild::Url));
                    children.extend(devel_project.as_deref().map(|project| MetaChild::Devel {
                        project,
                        package: None,
                    }));
                    assignments(&mut children, roles, flags);
                    // The projection orders repositories by name ascending; Rails renders DESC.
                    children.extend(
                        repositories
                            .iter()
                            .rev()
                            .map(|repository| MetaChild::Repository(repository.into())),
                    );
                    Self::Project(Meta {
                        name,
                        kind: (kind != "standard").then_some(kind.as_str()),
                        project: None,
                        children,
                    })
                }
                (
                    Resource::Package,
                    Details::Package {
                        title,
                        description,
                        url,
                        releasename,
                        bcntsynctag,
                        devel_project,
                        devel_package,
                        roles,
                        flags,
                    },
                ) => {
                    let mut children =
                        vec![MetaChild::Title(title), MetaChild::Description(description)];
                    children.extend(releasename.as_deref().map(MetaChild::ReleaseName));
                    children.extend(devel_project.as_deref().map(|project| MetaChild::Devel {
                        project,
                        package: devel_package.as_deref(),
                    }));
                    assignments(&mut children, roles, flags);
                    children.extend(present(url).map(MetaChild::Url));
                    children.extend(present(bcntsynctag).map(MetaChild::BcntSyncTag));
                    Self::Package(Meta {
                        name,
                        project: Some(project()?),
                        kind: None,
                        children,
                    })
                }
                (Resource::Repository, Details::Id) => Self::Repository {
                    project: project()?,
                    name,
                },
                (Resource::Person, Details::Person { realname }) => Self::Person {
                    login: name,
                    realname: realname.as_deref(),
                },
                (Resource::Issue, Details::Issue { tracker }) => Self::Issue { name, tracker },
                (Resource::Channel, Details::Channel { package }) => Self::Channel {
                    project: project()?,
                    package,
                    binary: None,
                },
                (
                    Resource::ChannelBinary,
                    Details::ChannelBinary {
                        package,
                        arch,
                        destination_project,
                        destination_package,
                        ..
                    },
                ) => Self::Channel {
                    project: project()?,
                    package,
                    // Both routes share the binary definition. Channel targets and their
                    // products, which OBS adds only in full mode, are not projected.
                    binary: Some(ChannelBinary {
                        name,
                        project: destination_project.as_deref(),
                        package: destination_package.as_deref(),
                        binaryarch: arch.as_deref(),
                    }),
                },
                (
                    Resource::PublishedBinary,
                    Details::Published {
                        repository,
                        package,
                        filename,
                        arch,
                        version,
                        versrel,
                        ..
                    },
                ) => {
                    let project = project()?;
                    let release = versrel.as_deref().zip(version.as_deref()).and_then(
                        |(versrel, version)| versrel.strip_prefix(version)?.strip_prefix('-'),
                    );
                    Self::PublishedBinary(PublishedBinary {
                        name,
                        project,
                        package: package.as_deref(),
                        repository,
                        version: version.as_deref(),
                        release,
                        arch: arch.as_deref(),
                        filename: basename(filename),
                        filepath: published_filepath(project, repository, filename),
                        kind: published_binary_type(filename),
                    })
                }
                (
                    Resource::PublishedPattern,
                    Details::Published {
                        repository,
                        filename,
                        arch,
                        ..
                    },
                ) => {
                    let project = project()?;
                    Self::Pattern(Pattern {
                        name,
                        project,
                        repository,
                        arch: arch.as_deref(),
                        filename: basename(filename),
                        filepath: published_filepath(project, repository, filename),
                        kind: filename.ends_with(".ymp").then_some("ymp"),
                    })
                }
                (Resource::PublishedRepoInfo, Details::Published { repository, .. }) => {
                    Self::RepoInfo(RepositoryRef {
                        project: project()?,
                        repository,
                    })
                }
                (
                    Resource::ReleasedBinary,
                    Details::ReleasedBinary {
                        repository,
                        arch,
                        package,
                        ..
                    },
                ) => Self::ReleasedBinary(ReleasedBinary {
                    project: project()?,
                    repository,
                    name,
                    arch,
                    publish: complete.then_some(Publish { package }),
                }),
                _ => return Err("search row details do not match the requested resource"),
            };
        Ok(entry)
    }
}

#[derive(Default, Serialize)]
struct Meta<'a> {
    #[serde(rename = "@name")]
    name: &'a str,
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    project: Option<&'a str>,
    #[serde(rename = "@kind", skip_serializing_if = "Option::is_none")]
    kind: Option<&'a str>,
    #[serde(rename = "$value", skip_serializing_if = "Vec::is_empty")]
    children: Vec<MetaChild<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum MetaChild<'a> {
    Title(&'a str),
    Description(&'a str),
    Link {
        #[serde(rename = "@project")]
        project: &'a str,
        #[serde(rename = "@vrevmode", skip_serializing_if = "Option::is_none")]
        vrevmode: Option<&'a str>,
    },
    Url(&'a str),
    ReleaseName(&'a str),
    Devel {
        #[serde(rename = "@project")]
        project: &'a str,
        #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
        package: Option<&'a str>,
    },
    Person {
        #[serde(rename = "@userid")]
        user: &'a str,
        #[serde(rename = "@role")]
        role: &'a str,
    },
    Group {
        #[serde(rename = "@groupid")]
        group: &'a str,
        #[serde(rename = "@role")]
        role: &'a str,
    },
    Lock(FlagSet<'a>),
    Build(FlagSet<'a>),
    Publish(FlagSet<'a>),
    Debuginfo(FlagSet<'a>),
    UseForBuild(FlagSet<'a>),
    Check(FlagSet<'a>),
    BinaryDownload(FlagSet<'a>),
    SourceAccess(FlagSet<'a>),
    Access(FlagSet<'a>),
    Repository(MetaRepository<'a>),
    BcntSyncTag(&'a str),
}

#[derive(Serialize)]
struct FlagSet<'a> {
    #[serde(rename = "$value")]
    rules: Vec<FlagRule<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum FlagRule<'a> {
    Enable(Scope<'a>),
    Disable(Scope<'a>),
}

#[derive(Serialize)]
struct Scope<'a> {
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    arch: Option<&'a str>,
    #[serde(rename = "@repository", skip_serializing_if = "Option::is_none")]
    repository: Option<&'a str>,
}

fn present(text: &Option<String>) -> Option<&str> {
    text.as_deref().filter(|text| !text.trim().is_empty())
}

fn assignments<'a>(children: &mut Vec<MetaChild<'a>>, roles: &'a [Role], flags: &'a [Flag]) {
    children.extend(roles.iter().filter_map(|role| {
        role.user.as_deref().map(|user| MetaChild::Person {
            user,
            role: &role.role,
        })
    }));
    children.extend(roles.iter().filter_map(|role| {
        role.group.as_deref().map(|group| MetaChild::Group {
            group,
            role: &role.role,
        })
    }));

    type FlagElement<'a> = fn(FlagSet<'a>) -> MetaChild<'a>;
    let flag_elements: [(&str, FlagElement<'a>); 9] = [
        ("lock", MetaChild::Lock),
        ("build", MetaChild::Build),
        ("publish", MetaChild::Publish),
        ("debuginfo", MetaChild::Debuginfo),
        ("useforbuild", MetaChild::UseForBuild),
        ("check", MetaChild::Check),
        ("binarydownload", MetaChild::BinaryDownload),
        ("sourceaccess", MetaChild::SourceAccess),
        ("access", MetaChild::Access),
    ];
    for (kind, element) in flag_elements {
        let rules: Vec<_> = flags
            .iter()
            .filter(|flag| flag.kind == kind)
            .map(|flag| {
                let scope = Scope {
                    arch: flag.arch.as_deref(),
                    repository: flag.repository.as_deref(),
                };
                if flag.state == "enable" {
                    FlagRule::Enable(scope)
                } else {
                    FlagRule::Disable(scope)
                }
            })
            .collect();
        if !rules.is_empty() {
            children.push(element(FlagSet { rules }));
        }
    }
}

#[derive(Serialize)]
struct MetaRepository<'a> {
    #[serde(rename = "@name")]
    name: &'a str,
    #[serde(rename = "@rebuild", skip_serializing_if = "Option::is_none")]
    rebuild: Option<&'a str>,
    #[serde(rename = "@block", skip_serializing_if = "Option::is_none")]
    block: Option<&'a str>,
    #[serde(rename = "@linkedbuild", skip_serializing_if = "Option::is_none")]
    linkedbuild: Option<&'a str>,
    #[serde(rename = "$value", skip_serializing_if = "Vec::is_empty")]
    children: Vec<RepoChild<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum RepoChild<'a> {
    ReleaseTarget(RepositoryRef<'a>),
    Path(RepositoryRef<'a>),
    HostSystem(RepositoryRef<'a>),
    Arch(&'a str),
}

#[derive(Serialize)]
struct RepositoryRef<'a> {
    #[serde(rename = "@project")]
    project: &'a str,
    #[serde(rename = "@repository")]
    repository: &'a str,
}

impl<'a> From<&'a Repository> for MetaRepository<'a> {
    fn from(repository: &'a Repository) -> Self {
        let mut children =
            Vec::with_capacity(repository.targets.len() + repository.architectures.len());
        type TargetElement<'a> = fn(RepositoryRef<'a>) -> RepoChild<'a>;
        let target_elements: [(&str, TargetElement<'a>); 3] = [
            ("releasetarget", RepoChild::ReleaseTarget),
            ("path", RepoChild::Path),
            ("hostsystem", RepoChild::HostSystem),
        ];
        for (kind, element) in target_elements {
            children.extend(
                repository
                    .targets
                    .iter()
                    .filter(|target| target.kind == kind)
                    .map(|target| {
                        element(RepositoryRef {
                            project: &target.project,
                            repository: &target.repository,
                        })
                    }),
            );
        }
        children.extend(
            repository
                .architectures
                .iter()
                .map(|arch| RepoChild::Arch(arch)),
        );
        Self {
            name: &repository.name,
            rebuild: repository.rebuild.as_deref(),
            block: repository.block.as_deref(),
            linkedbuild: repository.linkedbuild.as_deref(),
            children,
        }
    }
}

#[derive(Serialize)]
struct ChannelBinary<'a> {
    #[serde(rename = "@name")]
    name: &'a str,
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    project: Option<&'a str>,
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    package: Option<&'a str>,
    #[serde(rename = "@binaryarch", skip_serializing_if = "Option::is_none")]
    binaryarch: Option<&'a str>,
}

#[derive(Serialize)]
struct PublishedBinary<'a> {
    #[serde(rename = "@name")]
    name: &'a str,
    #[serde(rename = "@project")]
    project: &'a str,
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    package: Option<&'a str>,
    #[serde(rename = "@repository")]
    repository: &'a str,
    #[serde(rename = "@version", skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(rename = "@release", skip_serializing_if = "Option::is_none")]
    release: Option<&'a str>,
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    arch: Option<&'a str>,
    #[serde(rename = "@filename")]
    filename: &'a str,
    #[serde(rename = "@filepath")]
    filepath: String,
    #[serde(rename = "@type", skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
}

#[derive(Serialize)]
struct Pattern<'a> {
    #[serde(rename = "@name")]
    name: &'a str,
    #[serde(rename = "@project")]
    project: &'a str,
    #[serde(rename = "@repository")]
    repository: &'a str,
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    arch: Option<&'a str>,
    #[serde(rename = "@filename")]
    filename: &'a str,
    #[serde(rename = "@filepath")]
    filepath: String,
    #[serde(rename = "@type", skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
}

#[derive(Serialize)]
struct ReleasedBinary<'a> {
    #[serde(rename = "@project")]
    project: &'a str,
    #[serde(rename = "@repository")]
    repository: &'a str,
    #[serde(rename = "@name")]
    name: &'a str,
    #[serde(rename = "@arch")]
    arch: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    publish: Option<Publish<'a>>,
}

#[derive(Serialize)]
struct Publish<'a> {
    #[serde(rename = "@package")]
    package: &'a str,
}

fn basename(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, filename)| filename)
}

fn published_filepath(project: &str, repository: &str, path: &str) -> String {
    let prp = [project, repository];
    let slashes = prp
        .iter()
        .map(|part| part.matches(':').count())
        .sum::<usize>()
        + 2;
    let mut filepath =
        String::with_capacity(project.len() + repository.len() + slashes + path.len());
    for part in prp {
        for segment in part.split_inclusive(':') {
            filepath.push_str(segment);
            if segment.ends_with(':') {
                filepath.push('/');
            }
        }
        filepath.push('/');
    }
    filepath.push_str(path);
    filepath
}

fn published_binary_type(filename: &str) -> Option<&'static str> {
    if filename.ends_with(".rpm") {
        Some("rpm")
    } else if filename.ends_with(".deb") {
        Some("deb")
    } else if [".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar.zst"]
        .into_iter()
        .any(|suffix| filename.ends_with(suffix))
    {
        Some("arch")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    #[tokio::test]
    async fn published_binary_uses_served_path_and_separates_version_from_release() {
        let response = collection(
            Resource::PublishedBinary,
            false,
            SearchPage {
                matches: 4,
                limited: true,
                rows: vec![SearchRow {
                    name: "tools&extras".into(),
                    project: Some("home:alice:tools".into()),
                    details: Details::Published {
                        repository: "testing".into(),
                        package: Some("tools".into()),
                        filename: "pool/main/tools_1.2-beta-7_all.deb".into(),
                        arch: Some("all".into()),
                        version: Some("1.2-beta".into()),
                        versrel: Some("1.2-beta-7".into()),
                        path_project: Some("other:project".into()),
                        path_repository: Some("other-repository".into()),
                    },
                }],
            },
        )
        .unwrap();
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        let document = roxmltree::Document::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
        let root = document.root_element();
        assert_eq!(root.attribute("matches"), Some("4"));
        assert_eq!(root.attribute("limited"), Some("true"));
        let binary = root.first_element_child().unwrap();
        assert!(binary.has_tag_name("binary"));
        let attrs = [
            ("name", "tools&extras"),
            ("project", "home:alice:tools"),
            ("package", "tools"),
            ("repository", "testing"),
            ("version", "1.2-beta"),
            ("release", "7"),
            ("arch", "all"),
            ("filename", "tools_1.2-beta-7_all.deb"),
            (
                "filepath",
                "home:/alice:/tools/testing/pool/main/tools_1.2-beta-7_all.deb",
            ),
            ("type", "deb"),
        ];
        assert_eq!(binary.attributes().len(), attrs.len());
        for (name, value) in attrs {
            assert_eq!(binary.attribute(name), Some(value), "{name}");
        }
    }
}
