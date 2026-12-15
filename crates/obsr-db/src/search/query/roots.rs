//! Closed set of root relations. Every join preserves the resource key;
//! multi-valued relations are predicates or ordered, per-result aggregates.

use obsr_model::search::Resource;
use serde::Deserialize;

/// Facts authorized in the same snapshot as the result's identity.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "resource")]
pub enum Details {
    Id,
    Project {
        kind: String,
        title: String,
        description: String,
        url: Option<String>,
        devel_project: Option<String>,
        links: Vec<Link>,
        repositories: Vec<Repository>,
        roles: Vec<Role>,
        flags: Vec<Flag>,
    },
    Package {
        title: String,
        description: String,
        url: Option<String>,
        releasename: Option<String>,
        bcntsynctag: Option<String>,
        devel_project: Option<String>,
        devel_package: Option<String>,
        roles: Vec<Role>,
        flags: Vec<Flag>,
    },
    Person {
        realname: Option<String>,
    },
    Issue {
        tracker: String,
    },
    Channel {
        package: String,
    },
    ChannelBinary {
        package: String,
        channel: String,
        arch: Option<String>,
        destination_project: Option<String>,
        destination_package: Option<String>,
        destination_repository: Option<String>,
    },
    Published {
        repository: String,
        package: Option<String>,
        filename: String,
        arch: Option<String>,
        version: Option<String>,
        versrel: Option<String>,
        path_project: Option<String>,
        path_repository: Option<String>,
    },
    ReleasedBinary {
        package: String,
        repository: String,
        arch: String,
        source_project: String,
        source_package: String,
        transfer_id: i64,
    },
}

/// Visible project link in declaration order.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Link {
    pub project: String,
    pub vrevmode: String,
}

/// Named dependency, host system or release target.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Target {
    pub kind: String,
    pub project: String,
    pub repository: String,
}

/// Repository metadata without any hidden targets.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Repository {
    pub name: String,
    pub rebuild: Option<String>,
    pub block: Option<String>,
    pub linkedbuild: Option<String>,
    pub architectures: Vec<String>,
    pub targets: Vec<Target>,
}

/// One local assignment (exactly one of user and group).
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Role {
    pub role: String,
    pub user: Option<String>,
    pub group: Option<String>,
}

/// Ordered flag on the matched object.
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Flag {
    pub kind: String,
    pub state: String,
    pub repository: Option<String>,
    pub arch: Option<String>,
}

pub(super) struct Root {
    pub select: &'static str,
    pub from: &'static str,
    pub guard: &'static str,
    pub order: &'static str,
    pub count: &'static str,
}

const PROJECT: &str = "FROM visible_projects p";
const PACKAGE: &str = "FROM visible_packages k JOIN visible_projects p ON p.id=k.project_id";
const REPOSITORY: &str = "FROM visible_repositories r JOIN visible_projects p ON p.id=r.project_id";
const PUBLISHED: &str = "FROM current_published_search_entries e
    JOIN visible_repositories r ON r.id=e.repository_id
    JOIN visible_projects p ON p.id=r.project_id
    LEFT JOIN visible_packages k ON k.id=e.package_id
    LEFT JOIN visible_repositories path_r ON path_r.id=e.path_repository_id
    LEFT JOIN visible_projects path_p ON path_p.id=path_r.project_id";

pub(super) fn root(resource: Resource, full: bool) -> Root {
    let mut root = Root {
        select: "p.name, NULL::text, jsonb_build_object('resource','Id')",
        from: PROJECT,
        guard: "TRUE",
        order: "p.name",
        count: "count(*)",
    };
    match resource {
        Resource::Project => {
            if full {
                root.select = include_str!("project.sql");
            }
        }
        Resource::Package => {
            root.from = PACKAGE;
            root.order = "p.name,k.name";
            root.select = if full {
                include_str!("package.sql")
            } else {
                "k.name,p.name,jsonb_build_object('resource','Id')"
            };
        }
        Resource::Repository => {
            root.from = REPOSITORY;
            root.order = "p.name,r.name";
            root.select = "r.name,p.name,jsonb_build_object('resource','Id')";
        }
        Resource::Person => {
            root.from = "FROM users u";
            root.guard = "u.suspended_at IS NULL";
            root.order = "u.login";
            root.select =
                "u.login,NULL::text,jsonb_build_object('resource','Person','realname',u.realname)";
        }
        Resource::Issue => {
            // Multiple readable packages may refer to the same tracker issue.
            root.from = "FROM current_source_search_issues e JOIN visible_packages k ON k.id=e.package_id AND k.readable JOIN visible_projects p ON p.id=k.project_id";
            root.select = "DISTINCT ON (e.tracker,e.name) e.name,NULL::text,jsonb_build_object('resource','Issue','tracker',e.tracker)";
            root.count = "count(DISTINCT (e.tracker,e.name))";
            root.order = "e.tracker,e.name";
        }
        Resource::Channel => {
            root.from = "FROM current_source_search_channels e JOIN visible_packages k ON k.id=e.package_id AND k.readable JOIN visible_projects p ON p.id=k.project_id";
            root.select = "e.name,p.name,jsonb_build_object('resource','Channel','package',k.name)";
            root.order = "p.name,k.name,e.name";
        }
        Resource::ChannelBinary => {
            root.from = "FROM current_source_search_channel_binaries e
                JOIN visible_packages k ON k.id=e.package_id AND k.readable
                JOIN visible_projects p ON p.id=k.project_id
                LEFT JOIN visible_packages dest_k ON dest_k.id=e.destination_package_id AND dest_k.readable
                LEFT JOIN visible_repositories dest_r ON dest_r.id=e.destination_repository_id
                LEFT JOIN visible_projects dest_p ON dest_p.id=coalesce(dest_k.project_id,dest_r.project_id)";
            root.guard = "(e.destination_package_id IS NULL OR dest_k.id IS NOT NULL)
                AND (e.destination_repository_id IS NULL OR dest_r.id IS NOT NULL)";
            root.select =
                "e.name,p.name,jsonb_build_object('resource','ChannelBinary','package',k.name,
                'channel',e.channel_name,'arch',e.arch,'destination_project',dest_p.name,
                'destination_package',dest_k.name,'destination_repository',dest_r.name)";
            root.order = "p.name,k.name,e.channel_name,e.name,e.arch,e.id";
        }
        Resource::PublishedBinary | Resource::PublishedPattern | Resource::PublishedRepoInfo => {
            root.from = PUBLISHED;
            root.guard = match resource {
                Resource::PublishedBinary => {
                    "e.kind='binary' AND k.id IS NOT NULL
                    AND (e.path_repository_id IS NULL OR path_r.id IS NOT NULL)"
                }
                Resource::PublishedPattern => {
                    "e.kind='pattern' AND (e.path_repository_id IS NULL OR path_r.id IS NOT NULL)"
                }
                _ => {
                    "e.kind='repoinfo' AND (e.path_repository_id IS NULL OR path_r.id IS NOT NULL)"
                }
            };
            root.select =
                "e.name,p.name,jsonb_build_object('resource','Published','package',k.name,
                'repository',r.name,'filename',e.filename,'arch',e.arch,'version',e.version,
                'versrel',e.versrel,'path_project',path_p.name,'path_repository',path_r.name)";
            root.order =
                "e.version_sort_key DESC NULLS LAST,e.name,e.arch,p.name,r.name,e.filename,e.id";
        }
        Resource::ReleasedBinary => {
            root.from = "FROM artifact_transfers t JOIN artifact_transfer_targets a ON a.transfer_id=t.id
                JOIN visible_packages origin ON origin.id=t.source_package_id
                JOIN visible_projects src ON src.id=origin.project_id
                JOIN visible_packages k ON k.id=a.package_id
                JOIN visible_projects p ON p.id=k.project_id
                JOIN visible_repositories r ON r.id=a.repository_id AND r.project_id=p.id
                CROSS JOIN LATERAL (SELECT f->>'filename' AS name,a.arch,a.repository_id,a.package_id
                                    FROM jsonb_array_elements(a.files) f) e";
            root.guard = "t.kind='release' AND t.state='committed'";
            root.select = "e.name,p.name,jsonb_build_object('resource','ReleasedBinary','package',k.name,
                'repository',r.name,'arch',a.arch,'source_project',src.name,'source_package',origin.name,'transfer_id',t.id)";
            root.order = "p.name,r.name,k.name,a.arch,e.name,t.id,a.position";
        }
    }
    root
}
