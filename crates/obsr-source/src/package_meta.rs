//! Renders Package metadata snapshots for source-side changes.

use obsr_db::events::{self, NewEvent};
use obsr_db::source::meta_revisions::{
    MetaOwner, MetaRevisionError, MetaRevisionRepository, NewMetaRevision, PgMetaRevisions,
};
use obsr_db::source::packages::{PackageError, PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_db::source::references::PackageRef;
use obsr_model::events::{EventPayload, SourceChange, SourceChangedV1};
use obsr_model::types::{
    Arch, FlagKind, FlagState, GroupTitle, LocalRole, Login, PackageName, ProjectName, RepoName,
};
use obsr_model::xml;
use serde::Serialize;
use sqlx::PgTransaction;

#[derive(Debug, thiserror::Error)]
pub(crate) enum AuditError {
    #[error("detached referrer disappeared during synchronization")]
    MissingReferrer,
    #[error(transparent)]
    Project(#[from] ProjectError),
    #[error(transparent)]
    Package(#[from] PackageError),
    #[error(transparent)]
    History(#[from] MetaRevisionError),
    #[error(transparent)]
    Xml(#[from] xml::XmlError),
    #[error(transparent)]
    Event(#[from] serde_json::Error),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

pub(crate) fn sync_actor() -> Login {
    Login::try_from("_scmsync").expect("static SCM sync author is a valid login")
}

pub(crate) async fn record_detached(
    tx: &mut PgTransaction<'_>,
    referrers: Vec<PackageRef>,
    comment: &str,
) -> Result<(), AuditError> {
    if referrers.is_empty() {
        return Ok(());
    }
    let actor = sync_actor();
    for target in referrers {
        // The projection already locked these referrers before it cleared their
        // references. They can belong to other projects and source shards.
        let project = PgProjects
            .get_by_name(tx, &target.project)
            .await?
            .ok_or(AuditError::MissingReferrer)?;
        let row = PgPackages
            .get_by_name(tx, project.id, &target.package)
            .await?
            .ok_or(AuditError::MissingReferrer)?;
        let spec = PgPackages.load_meta(tx, row.id).await?;
        record_snapshot(
            tx,
            row.id,
            &target.project,
            &target.package,
            &spec,
            &actor,
            Some(comment),
        )
        .await?;
        append_event(
            tx,
            SourceChangedV1::new(target.project, target.package, SourceChange::Meta),
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn record_snapshot(
    tx: &mut PgTransaction<'_>,
    id: i64,
    project: &ProjectName,
    package: &PackageName,
    spec: &PackageMetaSpec,
    actor: &Login,
    comment: Option<&str>,
) -> Result<(), AuditError> {
    let xml = render(project, package, spec)?;
    PgMetaRevisions
        .commit(
            tx,
            MetaOwner::Package(id),
            NewMetaRevision {
                meta: xml.as_bytes(),
                user_login: actor,
                comment,
                request_id: None,
            },
        )
        .await?;
    Ok(())
}

pub(crate) async fn append_event<T: EventPayload>(
    tx: &mut PgTransaction<'_>,
    event: T,
) -> Result<(), AuditError> {
    let payload = serde_json::to_value(event)?;
    events::append(
        tx,
        &NewEvent {
            kind: T::TYPE,
            version: i16::try_from(T::VERSION).expect("event version fits i16"),
            payload: &payload,
        },
    )
    .await?;
    Ok(())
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
    ReleaseName(&'a str),
    Scmsync(&'a str),
    Devel {
        #[serde(rename = "@project")]
        project: &'a ProjectName,
        #[serde(rename = "@package")]
        package: &'a PackageName,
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
    Check(FlagSet<'a>),
    BinaryDownload(FlagSet<'a>),
    SourceAccess(FlagSet<'a>),
    Access(FlagSet<'a>),
    Url(&'a str),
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

/// Renders canonical `_meta` XML from the normalized Package metadata.
///
/// # Errors
/// Returns an error if the metadata cannot be serialized as OBS XML.
pub fn render(
    project: &ProjectName,
    name: &PackageName,
    spec: &PackageMetaSpec,
) -> Result<String, xml::XmlError> {
    let fields = &spec.fields;
    let mut children = vec![
        Element::Title(&fields.title),
        Element::Description(&fields.description),
    ];
    children.extend(fields.releasename.as_deref().map(Element::ReleaseName));
    children.extend(
        spec.scmsync
            .as_ref()
            .map(|url| Element::Scmsync(url.as_str())),
    );
    children.extend(fields.devel_package.as_ref().map(|target| Element::Devel {
        project: &target.project,
        package: &target.package,
    }));

    let meta = &spec.children;
    let mut people: Vec<_> = meta.people.iter().collect();
    people.sort_unstable_by_key(|person| (person.role.as_str(), &person.login));
    children.extend(people.into_iter().map(|person| Element::Person {
        user: &person.login,
        role: person.role,
    }));
    let mut groups: Vec<_> = meta.groups.iter().collect();
    groups.sort_unstable_by_key(|group| (group.role.as_str(), &group.title));
    children.extend(groups.into_iter().map(|group| Element::Group {
        title: &group.title,
        role: group.role,
    }));
    for kind in [
        FlagKind::Lock,
        FlagKind::Build,
        FlagKind::Publish,
        FlagKind::Debuginfo,
        FlagKind::UseForBuild,
        FlagKind::Check,
        FlagKind::BinaryDownload,
        FlagKind::SourceAccess,
        FlagKind::Access,
    ] {
        let rules: Vec<_> = meta
            .flags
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
        if !rules.is_empty() {
            let set = FlagSet { rules };
            children.push(match kind {
                FlagKind::Lock => Element::Lock(set),
                FlagKind::Build => Element::Build(set),
                FlagKind::Publish => Element::Publish(set),
                FlagKind::Debuginfo => Element::Debuginfo(set),
                FlagKind::UseForBuild => Element::UseForBuild(set),
                FlagKind::Check => Element::Check(set),
                FlagKind::BinaryDownload => Element::BinaryDownload(set),
                FlagKind::SourceAccess => Element::SourceAccess(set),
                FlagKind::Access => Element::Access(set),
            });
        }
    }
    children.extend(
        fields
            .url
            .as_deref()
            .filter(|text| !text.trim().is_empty())
            .map(Element::Url),
    );
    children.extend(
        fields
            .bcntsynctag
            .as_deref()
            .filter(|text| !text.trim().is_empty())
            .map(Element::BcntSyncTag),
    );
    xml::to_string(&Package {
        name,
        project,
        children,
    })
}
