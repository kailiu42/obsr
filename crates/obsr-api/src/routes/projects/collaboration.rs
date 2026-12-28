//! OBS package commands that read or transfer pinned source trees.

use std::sync::Mutex;

use axum::{
    extract::Query,
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use obsr_backend::source::{
    CommitOptions, ServiceAccess, SourceErrorKind, SourceFuture, SourceServiceError,
    collaboration::{
        BranchOptions, BranchResult, CollaborationAccess, CollaborationCandidate, CopyOptions,
        DiffOptions, MutationPreview, ReadObservation, SourceDiff, SourcePackage,
    },
};
use obsr_db::source::{
    packages::{PackageRepository, PgPackages},
    projects::{PgProjects, ProjectRepository},
};
use obsr_model::{
    types::{LinkRev, PackageName, ProjectName, Rev, RevSpec},
    xml::{
        ApiStatus,
        status::{StatusData, StatusItem},
    },
    yocto::YoctoRole,
};
use serde::{Deserialize, de::DeserializeOwned};
use url::form_urlencoded;

use super::{MetadataRenderer, flag, query_params, required};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, LockMode, Subject},
    error::ApiError,
    routes::files::{revision::committed_response, special},
    source::{
        invalid, scm,
        services::{self, Access},
        unsupported, xml,
    },
};

#[derive(Deserialize)]
struct CopyQuery {
    oproject: Option<ProjectName>,
    opackage: Option<PackageName>,
    orev: Option<RevSpec>,
    olinkrev: Option<LinkRev>,
    expand: Option<String>,
    keeplink: Option<String>,
    comment: Option<String>,
    requestid: Option<u64>,
}

pub(crate) async fn copy(
    state: &AppState,
    actor: &Principal,
    project: ProjectName,
    package: PackageName,
    uri: &Uri,
    condition: Option<&DestinationCondition>,
) -> Result<Response, ApiError> {
    let query: CopyQuery = parse(uri)?;
    check_origin(query.oproject.as_ref(), query.opackage.as_ref())?;
    let source = SourcePackage {
        project: query.oproject.unwrap_or_else(|| project.clone()),
        package: query.opackage.unwrap_or_else(|| package.clone()),
    };
    let options = CopyOptions {
        target: SourcePackage { project, package },
        source,
        orev: query.orev,
        olinkrev: query.olinkrev,
        expand: enabled(query.expand, "expand")?,
        keeplink: enabled(query.keeplink, "keeplink")?,
    };
    let commit = commit(actor, query.comment.as_deref(), query.requestid)?;
    let subject = state.authz.subject_uncached(actor).await?;
    let access = MutationAccess::new(state, &subject, MutationKind::Copy, condition);
    let revision = state
        .sources
        .copy_sources(options, commit, &MetadataRenderer, &access)
        .await
        .map_err(command_error)?;
    state.authz.invalidate().await;
    committed_response(&revision)
}

#[derive(Deserialize)]
struct BranchQuery {
    target_project: Option<ProjectName>,
    target_package: Option<PackageName>,
    rev: Option<RevSpec>,
    linkrev: Option<LinkRev>,
    ignoredevel: Option<String>,
    force: Option<String>,
    noaccess: Option<String>,
    missingok: Option<String>,
    newinstance: Option<String>,
    add_repositories: Option<String>,
    comment: Option<String>,
}

pub(crate) async fn branch(
    state: &AppState,
    actor: &Principal,
    project: ProjectName,
    package: PackageName,
    uri: &Uri,
    condition: Option<&DestinationCondition>,
) -> Result<Response, ApiError> {
    let query: BranchQuery = parse(uri)?;
    let options = BranchOptions {
        source: SourcePackage { project, package },
        target_project: query.target_project,
        target_package: query.target_package,
        rev: query.rev,
        linkrev: query.linkrev,
        ignoredevel: enabled(query.ignoredevel, "ignoredevel")?,
        force: enabled(query.force, "force")?,
        noaccess: enabled(query.noaccess, "noaccess")?,
        missingok: enabled(query.missingok, "missingok")?,
        newinstance: enabled(query.newinstance, "newinstance")?,
        add_repositories: enabled(query.add_repositories, "add_repositories")?,
    };
    let commit = commit(actor, query.comment.as_deref(), None)?;
    let subject = state.authz.subject_uncached(actor).await?;
    let kind = MutationKind::Branch {
        protect_new_project: state.authz.settings().await?.default_access_disabled,
    };
    let access = MutationAccess::new(state, &subject, kind, condition);
    let BranchResult { source, target, .. } = state
        .sources
        .branch_sources(options, commit, &MetadataRenderer, &access)
        .await
        .map_err(command_error)?;
    state.authz.invalidate().await;

    let data = [
        ("target_project", target.project.as_str()),
        ("target_package", target.package.as_str()),
        ("project", source.project.as_str()),
        ("package", source.package.as_str()),
        ("targetproject", target.project.as_str()),
        ("targetpackage", target.package.as_str()),
        ("sourceproject", source.project.as_str()),
        ("sourcepackage", source.package.as_str()),
    ];
    xml(&ApiStatus {
        code: "ok".into(),
        origin: None,
        items: std::iter::once(StatusItem::Summary("Ok".into()))
            .chain(data.into_iter().map(|(name, value)| {
                StatusItem::Data(StatusData {
                    name: name.into(),
                    value: value.into(),
                })
            }))
            .collect(),
    })
}

#[derive(Deserialize)]
struct DiffQuery {
    oproject: Option<ProjectName>,
    opackage: Option<PackageName>,
    rev: Option<RevSpec>,
    orev: Option<RevSpec>,
    linkrev: Option<LinkRev>,
    olinkrev: Option<String>,
    expand: Option<String>,
    meta: Option<String>,
    missingok: Option<String>,
    unified: Option<String>,
    view: Option<String>,
    filelimit: Option<usize>,
    tarlimit: Option<usize>,
    withissues: Option<String>,
    onlyissues: Option<String>,
    cacheonly: Option<String>,
    nodiff: Option<String>,
}

pub(super) async fn diff(
    state: &AppState,
    actor: &Principal,
    project: ProjectName,
    package: PackageName,
    uri: &Uri,
    link_diff: bool,
) -> Result<Response, ApiError> {
    let mut query: DiffQuery = parse(uri)?;
    if link_diff {
        // A linkdiff derives the old side and always expands the particular link.
        query.oproject = None;
        query.opackage = None;
        query.orev = None;
        query.olinkrev = None;
        query.expand = None;
        query.meta = None;
        query.missingok = None;
    } else {
        check_origin(query.oproject.as_ref(), query.opackage.as_ref())?;
        if let Some(rev) = &query.olinkrev
            && rev != "linkrev"
            && rev.parse::<LinkRev>().is_err()
        {
            return Err(invalid("olinkrev"));
        }
        for (name, value) in [("cacheonly", query.cacheonly), ("nodiff", query.nodiff)] {
            if enabled(value, name)? {
                return Err(unsupported(name));
            }
        }
    }
    let files = form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .filter(|(name, _)| matches!(name.as_ref(), "file" | "file[]"))
        .map(|(_, value)| value.into_owned())
        .collect();
    let options = DiffOptions {
        new: SourcePackage { project, package },
        old_project: query.oproject,
        old_package: query.opackage,
        rev: query.rev,
        orev: query.orev,
        linkrev: query.linkrev,
        olinkrev: query.olinkrev,
        link_diff,
        expand: enabled(query.expand, "expand")?,
        meta: enabled(query.meta, "meta")?,
        missingok: enabled(query.missingok, "missingok")?,
        files,
        unified: enabled(query.unified, "unified")?,
        xml: query.view.as_deref() == Some("xml"),
        file_limit: query.filelimit,
        tar_limit: query.tarlimit,
        with_issues: enabled(query.withissues, "withissues")?,
        only_issues: enabled(query.onlyissues, "onlyissues")?,
    };
    let subject = state.authz.subject_uncached(actor).await?;
    let access = DiffAccess::new(state, &subject, &options);
    let SourceDiff { content_type, body } = state
        .sources
        .diff_sources(options, &access)
        .await
        .map_err(|error| match error.code.as_str() {
            "not_link" if link_diff => {
                ApiError::rescued_backend(StatusCode::BAD_REQUEST, "not a link")
            }
            _ => command_error(error),
        })?;
    Ok(([(header::CONTENT_TYPE, content_type)], body).into_response())
}

pub(crate) async fn pure_diff(
    state: &AppState,
    subject: &Subject,
    options: DiffOptions,
) -> Result<Response, ApiError> {
    let SourceDiff { content_type, body } = read_diff(state, subject, options).await?;
    Ok(([(header::CONTENT_TYPE, content_type)], body).into_response())
}

pub(crate) async fn read_diff(
    state: &AppState,
    subject: &Subject,
    options: DiffOptions,
) -> Result<SourceDiff, ApiError> {
    check_origin(options.old_project.as_ref(), options.old_package.as_ref())?;
    let access = DiffAccess::new(state, subject, &options);
    state
        .sources
        .diff_sources_pure(options, &access)
        .await
        .map_err(command_error)
}

fn parse<T: DeserializeOwned>(uri: &Uri) -> Result<T, ApiError> {
    query_params(Query::try_from_uri(uri))
}

fn enabled(value: Option<String>, name: &str) -> Result<bool, ApiError> {
    Ok(flag(value.as_deref(), name)?.unwrap_or_default())
}

fn check_origin(
    project: Option<&ProjectName>,
    package: Option<&PackageName>,
) -> Result<(), ApiError> {
    if package.is_some() {
        required(project.map(ProjectName::as_str), "oproject")?;
    }
    Ok(())
}

fn commit<'a>(
    actor: &'a Principal,
    comment: Option<&'a str>,
    request_id: Option<u64>,
) -> Result<CommitOptions<'a>, ApiError> {
    let Principal::User { login, .. } = actor else {
        return Err(ApiError::authentication_required());
    };
    Ok(CommitOptions {
        user: login,
        comment,
        request_id,
        expected_rev: None,
        deferred: Default::default(),
    })
}

fn command_error(error: SourceServiceError) -> ApiError {
    if matches!(error.code.as_str(), "diff_too_large" | "diff_limit") {
        return ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, error.code, error.summary);
    }
    if error.kind == SourceErrorKind::Conflict {
        return ApiError::new(StatusCode::CONFLICT, error.code, error.summary);
    }
    error.into()
}

struct DiffAccess<'a> {
    state: &'a AppState,
    subject: &'a Subject,
    read: Access<'a>,
    missing_projects: [Option<ProjectName>; 2],
}

impl<'a> DiffAccess<'a> {
    fn new(state: &'a AppState, subject: &'a Subject, options: &DiffOptions) -> Self {
        let zero = |rev: Option<&RevSpec>| rev.is_some_and(|rev| rev.as_str() == "0");
        Self {
            state,
            subject,
            read: Access::new(state, subject),
            missing_projects: [
                (options.missingok || zero(options.rev.as_ref()))
                    .then(|| options.new.project.clone()),
                options
                    .old_project
                    .as_ref()
                    .filter(|_| options.missingok || zero(options.orev.as_ref()))
                    .cloned(),
            ],
        }
    }
}

impl ServiceAccess for DiffAccess<'_> {
    fn check<'a>(
        &'a self,
        project: &'a ProjectName,
        package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            let result = check_requested(self.state, self.subject, project, package).await;
            if matches!(result, Err(Denial::UnknownProject(_)))
                && package.is_none()
                && self
                    .missing_projects
                    .iter()
                    .flatten()
                    .any(|name| name == project)
                && live_project_id(self.state, project).await?.is_none()
            {
                return Ok(());
            }
            result.map_err(policy_error)
        })
    }

    fn check_observed<'a>(&'a self, input: &'a ReadObservation) -> SourceFuture<'a, ()> {
        Box::pin(async move { self.read.observed_protection(input).await.map(|_| ()) })
    }
}

#[derive(Clone, Copy)]
enum MutationKind {
    Copy,
    Branch { protect_new_project: bool },
}

#[derive(Clone, Copy)]
pub(crate) enum DestinationVersion {
    Absent,
    Revision(Rev),
}

impl DestinationVersion {
    fn matches(self, package_exists: bool, head: Option<Rev>) -> bool {
        match self {
            Self::Absent => !package_exists,
            Self::Revision(expected) => package_exists && head.unwrap_or(Rev::new(0)) == expected,
        }
    }
}

pub(crate) struct DestinationCondition {
    expected: DestinationVersion,
    target: Mutex<Option<SourcePackage>>,
}

impl DestinationCondition {
    pub(crate) fn new(expected: DestinationVersion) -> Self {
        Self {
            expected,
            target: Mutex::default(),
        }
    }

    pub(crate) fn into_target(self) -> Option<SourcePackage> {
        self.target
            .into_inner()
            .expect("destination observation lock")
    }

    fn check(&self, preview: &MutationPreview) -> Result<(), SourceServiceError> {
        *self.target.lock().expect("destination observation lock") = Some(preview.target.clone());
        if self
            .expected
            .matches(preview.package_id.is_some(), preview.head)
        {
            Ok(())
        } else {
            Err(stale())
        }
    }
}

struct MutationAccess<'a> {
    state: &'a AppState,
    subject: &'a Subject,
    read: Access<'a>,
    kind: MutationKind,
    protection: Mutex<ProtectionCheck>,
    condition: Option<&'a DestinationCondition>,
}

impl<'a> MutationAccess<'a> {
    fn new(
        state: &'a AppState,
        subject: &'a Subject,
        kind: MutationKind,
        condition: Option<&'a DestinationCondition>,
    ) -> Self {
        Self {
            state,
            subject,
            read: Access::new(state, subject),
            kind,
            protection: Mutex::default(),
            condition,
        }
    }

    async fn existing_denial(
        &self,
        name: &ProjectName,
        id: i64,
        error: Denial,
    ) -> SourceServiceError {
        match error {
            Denial::UnknownPackage { .. } => stale(),
            Denial::UnknownProject(_) => match live_project_id(self.state, name).await {
                Ok(Some(current)) if current == id => policy_error(error),
                Ok(_) => stale(),
                Err(error) => error,
            },
            _ => policy_error(error),
        }
    }

    async fn target_protection(
        &self,
        preview: &MutationPreview,
    ) -> Result<Protection, SourceServiceError> {
        let SourcePackage { project, package } = &preview.target;
        let Some(project_id) = preview.project_id else {
            if live_project_id(self.state, project).await?.is_some() {
                return Err(stale());
            }
            if matches!(self.kind, MutationKind::Copy) {
                return Err(policy_error(Denial::UnknownProject(project.clone())));
            }
            let _authorized = self
                .state
                .authz
                .create_project(self.subject, project)
                .await
                .map_err(|error| write_error(error, "create_project_no_permission"))?;
            return Ok(Protection {
                hidden: preview.new_project_noaccess,
                sources: false,
            });
        };

        if let Some(package_id) = preview.package_id {
            let scope = match self
                .state
                .authz
                .package(self.subject, project, package)
                .await
            {
                Ok(scope) => scope,
                Err(error) => return Err(self.existing_denial(project, project_id, error).await),
            };
            if scope.project().id() != project_id || scope.id() != package_id {
                return Err(stale());
            }
            if self.condition.is_some() {
                scope.source_access().map_err(policy_error)?;
            }
            let _authorized = scope
                .modify(LockMode::Enforce)
                .map_err(|error| write_error(error, "update_package_not_authorized"))?;
            if preview.update_project_meta {
                let _authorized = scope
                    .project()
                    .modify(LockMode::Enforce)
                    .map_err(|error| write_error(error, "update_project_not_authorized"))?;
            }
            let mut conn = self.state.pool.acquire().await?;
            scm::ensure_writable_in(&mut conn, project_id, Some(package_id)).await?;
            return Ok(Protection {
                hidden: scope.project().hidden(),
                sources: scope.source_protected(),
            });
        }

        let scope = match self.state.authz.project(self.subject, project).await {
            Ok(scope) => scope,
            Err(error) => return Err(self.existing_denial(project, project_id, error).await),
        };
        if scope.id() != project_id {
            return Err(stale());
        }
        scope
            .check_create_package()
            .map_err(|error| write_error(error, "create_package_not_authorized"))?;
        // Creating a package already requires project change rights under the same lock.
        let mut conn = self.state.pool.acquire().await?;
        scm::ensure_writable_in(&mut conn, project_id, None).await?;
        if PgPackages
            .get_by_name(&mut conn, project_id, package)
            .await?
            .is_some()
        {
            return Err(stale());
        }
        Ok(Protection {
            hidden: scope.hidden(),
            sources: scope.source_protected(),
        })
    }

    async fn check_source_role(&self, project_id: i64) -> Result<(), SourceServiceError> {
        let mut conn = self.state.pool.acquire().await?;
        if scm::project_role(&mut conn, project_id).await? == Some(YoctoRole::Layer) {
            return Err(SourceServiceError::new(
                SourceErrorKind::Unsupported,
                "unsupported",
                "Unsupported: copying or branching a Layer package",
            ));
        }
        Ok(())
    }
}

impl ServiceAccess for MutationAccess<'_> {
    fn check<'a>(
        &'a self,
        project: &'a ProjectName,
        package: Option<&'a PackageName>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            if let Some(package) = package {
                let scope = services::read_package(self.state, self.subject, project, package)
                    .await
                    .map_err(policy_error)?;
                return self.check_source_role(scope.project().id()).await;
            }
            services::read_project(self.state, self.subject, project)
                .await
                .map_err(policy_error)
        })
    }

    fn check_observed<'a>(&'a self, input: &'a ReadObservation) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            let (hidden, sources) = self.read.observed_protection(input).await?;
            if let (Some(project_id), Some(_)) = (input.project_id, input.package_id) {
                self.check_source_role(project_id).await?;
            }
            let mut protection = self
                .protection
                .lock()
                .expect("collaboration protection lock");
            protection.source.hidden |= hidden;
            protection.source.sources |= sources;
            // Preparing the destination can discover additional dependencies (e.g. a raw
            // copied _link). They must not weaken the protection already approved.
            protection.check()
        })
    }
}

impl CollaborationAccess for MutationAccess<'_> {
    fn protect_new_branch_project(&self) -> bool {
        matches!(
            self.kind,
            MutationKind::Branch {
                protect_new_project: true
            }
        )
    }

    fn check_target<'a>(&'a self, preview: &'a MutationPreview) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            let target = self.target_protection(preview).await?;
            let mut protection = self
                .protection
                .lock()
                .expect("collaboration protection lock");
            protection.target = Some(target);
            protection.check()?;
            if let Some(condition) = self.condition {
                condition.check(preview)?;
            }
            Ok(())
        })
    }

    fn check_candidate<'a>(
        &'a self,
        candidate: &'a CollaborationCandidate<'_>,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            if let Some(project_id) = candidate.project_id() {
                let mut conn = self.state.pool.acquire().await?;
                scm::ensure_writable_in(&mut conn, project_id, candidate.package_id()).await?;
            }
            special::authorize_collaboration_candidate(self.state, self.subject, candidate).await
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Protection {
    hidden: bool,
    sources: bool,
}

#[derive(Default)]
struct ProtectionCheck {
    source: Protection,
    target: Option<Protection>,
}

impl ProtectionCheck {
    fn check(&self) -> Result<(), SourceServiceError> {
        if self.target.is_some_and(|target| {
            (self.source.hidden && !target.hidden) || (self.source.sources && !target.sources)
        }) {
            return Err(SourceServiceError::new(
                SourceErrorKind::Forbidden,
                "source_access_no_permission",
                "The destination does not preserve source protection",
            ));
        }
        Ok(())
    }
}

async fn check_requested(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: Option<&PackageName>,
) -> Result<(), Denial> {
    match package {
        Some(package) => services::read_package(state, subject, project, package)
            .await
            .map(|_| ()),
        None => services::read_project(state, subject, project).await,
    }
}

async fn live_project_id(
    state: &AppState,
    name: &ProjectName,
) -> Result<Option<i64>, SourceServiceError> {
    let mut conn = state.pool.acquire().await?;
    Ok(PgProjects
        .get_by_name(&mut conn, name)
        .await?
        .map(|row| row.id))
}

fn stale() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "stale_revision",
        "source collaboration inputs changed",
    )
}

fn policy_error(error: Denial) -> SourceServiceError {
    if matches!(error, Denial::UnknownProject(_)) {
        return SourceServiceError::new(
            SourceErrorKind::NotFound,
            "unknown_project",
            "Unknown project",
        );
    }
    let summary = error.to_string();
    let error = ApiError::from(error);
    let kind = match error.status() {
        StatusCode::FORBIDDEN => SourceErrorKind::Forbidden,
        StatusCode::NOT_FOUND => SourceErrorKind::NotFound,
        _ => SourceErrorKind::Internal,
    };
    SourceServiceError::new(kind, error.code(), summary)
}

fn write_error(error: Denial, code: &'static str) -> SourceServiceError {
    if matches!(error, Denial::Forbidden | Denial::Locked) {
        return SourceServiceError::new(SourceErrorKind::Forbidden, code, error.to_string());
    }
    policy_error(error)
}

#[cfg(test)]
mod tests {
    use super::DestinationVersion;
    use obsr_model::types::Rev;

    #[test]
    fn absent_target_and_empty_history_are_distinct() {
        let absent = DestinationVersion::Absent;
        let empty = DestinationVersion::Revision(Rev::new(0));
        let numbered = DestinationVersion::Revision(Rev::new(4));
        assert!(absent.matches(false, None));
        assert!(!absent.matches(true, None));
        assert!(empty.matches(true, None));
        assert!(!empty.matches(false, None));
        assert!(numbered.matches(true, Some(Rev::new(4))));
        assert!(!numbered.matches(true, Some(Rev::new(5))));
    }
}
