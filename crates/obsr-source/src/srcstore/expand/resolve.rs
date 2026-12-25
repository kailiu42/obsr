use std::collections::HashSet;

use axum::http::StatusCode;
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_db::source::services::{self, RunSelector, RunState};
use obsr_model::service::ServiceMark;
use obsr_model::types::{FlagKind, FlagState, PackageName, ProjectName, Rev, SrcMd5, VRev};
use obsr_model::xml::{Link, link::LinkPatch};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::MutationPreview;
use obsr_storage_client::v1::{
    ExpandRequest, ExpandService, ExpandServiceState, ExpansionPin, HopPin, LinkHop,
};
use sqlx::PgConnection;

use super::super::snapshot::{self, Guards, PackageRows, Selection};
use super::{
    SrcstoreState, blob, corrupt_tree, database_error, digest_marker, expanded_error_markers,
    expansion_changed, files,
};
use crate::link::spec::{self, TargetRef};
use crate::manifest::{link_digest, tree_digest};
use crate::revision::LinkVRev;

const MAX_DEPTH: usize = 64;

pub(in crate::srcstore) struct Node {
    pub(in crate::srcstore) project: ProjectName,
    pub(in crate::srcstore) package: PackageName,
    pub(in crate::srcstore) id: Option<i64>,
    pub(in crate::srcstore) shard: i64,
    pub(in crate::srcstore) srcmd5: SrcMd5,
    pub(in crate::srcstore) entries: Vec<TreeEntry>,
    pub(in crate::srcstore) rev: Option<Rev>,
    pub(in crate::srcstore) is_upload: bool,
    pub(in crate::srcstore) head: Option<Rev>,
    vrev: Option<VRev>,
    service_source: Option<SrcMd5>,
}

impl Node {
    fn new(
        project: ProjectName,
        package: PackageName,
        id: Option<i64>,
        shard: i64,
        srcmd5: SrcMd5,
        entries: Vec<TreeEntry>,
        revision: Option<SourceRevision>,
    ) -> Self {
        let (rev, vrev) = revision.map_or((None, None), |rev| (Some(rev.rev), rev.vrev));
        Self {
            project,
            package,
            id,
            shard,
            srcmd5,
            entries,
            rev,
            is_upload: false,
            head: None,
            vrev,
            service_source: None,
        }
    }

    fn empty(project: ProjectName, package: PackageName, shard: i64) -> Self {
        Self::new(
            project,
            package,
            None,
            shard,
            tree_digest(&[]),
            Vec::new(),
            None,
        )
    }

    fn draft(
        state: &SrcstoreState,
        project: &ProjectName,
        package: &PackageName,
        package_id: Option<i64>,
        srcmd5: &SrcMd5,
        entries: &[TreeEntry],
    ) -> Self {
        Self::new(
            project.clone(),
            package.clone(),
            package_id,
            state.shard().id.0,
            srcmd5.clone(),
            entries.to_vec(),
            None,
        )
    }

    pub(super) fn location(&self) -> blob::Location<'_> {
        blob::Location::project(&self.project, &self.package, self.shard)
    }

    fn original_srcmd5(&self) -> &SrcMd5 {
        self.service_source.as_ref().unwrap_or(&self.srcmd5)
    }

    async fn resolve_service(
        &mut self,
        state: &SrcstoreState,
        guards: &mut Guards,
    ) -> Result<Option<ExpandService>, ApiError> {
        let (mut marked, mut original) = (None, None);
        for entry in &self.entries {
            match entry {
                TreeEntry::Pseudo {
                    kind: PseudoEntry::Service,
                    md5,
                } => marked = Some(md5),
                TreeEntry::Pseudo {
                    kind: PseudoEntry::LService,
                    md5,
                } => original = Some(md5),
                _ => {}
            }
        }
        let (mark, source) = match (marked, original) {
            (None, None) => return Ok(None),
            (Some(mark), None) => (ServiceMark(mark.clone()), self.srcmd5.as_str()),
            (None, Some(source)) => (
                self.srcmd5
                    .as_str()
                    .parse()
                    .map_err(|_| corrupt_tree("service result has a non-MD5 key"))?,
                source.as_str(),
            ),
            (Some(_), Some(_)) => return Err(corrupt_tree("conflicting service tree markers")),
        };
        let id = self.id.expect("a marked service tree is persisted");
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let run = services::get(&mut conn, RunSelector::Mark(id, &mark))
            .await
            .map_err(database_error)?
            .ok_or_else(|| corrupt_tree("service tree has no associated run"))?;
        guards.service(&run);
        if run.srcmd5.as_str() != source {
            return Err(corrupt_tree("service run points to another source tree"));
        }
        let service_state = match run.state {
            RunState::Pending => ExpandServiceState::Pending,
            RunState::Running => ExpandServiceState::Running,
            RunState::Succeeded => ExpandServiceState::Succeeded,
            RunState::Failed => ExpandServiceState::Failed,
        };
        if run.state == RunState::Succeeded {
            if original.is_none() {
                let digest = mark.0.clone().into();
                let entries = PgSources
                    .get_tree(&mut conn, id, &digest)
                    .await
                    .map_err(database_error)?
                    .ok_or_else(|| corrupt_tree("successful service run has no result tree"))?;
                if digest_marker(&entries, PseudoEntry::LService)
                    .as_ref()
                    .map(SrcMd5::as_str)
                    != Some(source)
                    || digest_marker(&entries, PseudoEntry::Service).is_some()
                {
                    return Err(corrupt_tree("service result has inconsistent provenance"));
                }
                self.entries = entries;
                self.srcmd5 = digest;
            } else {
                let revision = PgSources
                    .get_revision(&mut conn, id, RevisionSelector::Number(run.rev))
                    .await
                    .map_err(database_error)?
                    .ok_or_else(|| corrupt_tree("service result has no original revision"))?;
                self.rev = Some(revision.rev);
                self.vrev = revision.vrev;
            }
            self.service_source = Some(run.srcmd5);
        } else if original.is_some() {
            return Err(corrupt_tree("unsettled service run has a published result"));
        }
        Ok(Some(ExpandService {
            project: self.project.clone(),
            package: self.package.clone(),
            mark,
            state: service_state,
            error: run.error,
        }))
    }

    async fn unpin(
        &mut self,
        state: &SrcstoreState,
        guards: &mut Guards,
    ) -> Result<Option<SrcMd5>, ApiError> {
        let (inner, local) = if let Some(inner) = digest_marker(&self.entries, PseudoEntry::Link) {
            let local = digest_marker(&self.entries, PseudoEntry::Local)
                .ok_or_else(|| corrupt_tree("stored /LINK has no matching /LOCAL"))?;
            (inner, local)
        } else if let [entry @ TreeEntry::File { name, .. }] = self.entries.as_slice()
            && name.as_str() == "_linkerror"
            && tree_digest(&self.entries) != self.srcmd5
        {
            expanded_error_markers(state, self.location(), entry).await?
        } else {
            return Ok(None);
        };
        if local == self.srcmd5 || link_digest(&inner, &local) != self.srcmd5 {
            return Err(corrupt_tree(
                "stored expansion checksum does not match /LINK and /LOCAL",
            ));
        }
        let id = self.id.expect("an expanded tree is persisted");
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        self.entries = PgSources
            .get_tree(&mut conn, id, &local)
            .await
            .map_err(database_error)?
            .ok_or_else(|| corrupt_tree("stored /LOCAL tree is missing"))?;
        if !self.entries.iter().any(|entry| entry.name() == "_link") {
            return Err(corrupt_tree("stored /LOCAL tree does not contain a link"));
        }
        let selector = Selection::Tree(local.clone());
        let input = snapshot::read_revision(&mut conn, id, &selector).await?;
        guards.revision(id, &selector, &input);
        (self.rev, self.vrev) = input
            .revision
            .map_or((None, None), |rev| (Some(rev.rev), rev.vrev));
        self.srcmd5 = local;
        Ok(Some(inner))
    }
}

pub(in crate::srcstore) struct Chain {
    pub(in crate::srcstore) links: Vec<ResolvedLink>,
    pub(super) leaf: Node,
    pub(super) vrev: Option<VRev>,
}

pub(in crate::srcstore) enum Outcome {
    Ready(Chain),
    LinkError(String),
    ServiceBlocked(ExpandService),
}

pub(in crate::srcstore) struct Resolution {
    pub(in crate::srcstore) outcome: Outcome,
    pub(in crate::srcstore) hops: Vec<LinkHop>,
    pub(in crate::srcstore) source: Option<(Option<Rev>, SrcMd5)>,
    pub(in crate::srcstore) service: Option<ExpandService>,
    pub(super) pins: Vec<HopPin>,
}

#[derive(Default)]
struct Trace<'a> {
    hops: Vec<LinkHop>,
    service: Option<ExpandService>,
    source: Option<(Option<Rev>, SrcMd5)>,
    pins: Pins<'a>,
    discovered: Vec<HopPin>,
}

impl Trace<'_> {
    fn finish(self, outcome: Outcome) -> Resolution {
        Resolution {
            outcome,
            hops: self.hops,
            service: self.service,
            source: self.source,
            pins: self.discovered,
        }
    }
}

#[derive(Default)]
enum Pins<'a> {
    #[default]
    Untracked,
    Discover,
    Replay(&'a [HopPin]),
}

#[derive(Clone, Copy)]
enum Purpose<'a> {
    Published,
    ServiceDraft,
    Collaboration(&'a MutationPreview),
}

pub(in crate::srcstore) struct ResolvedLink {
    pub(super) local: Node,
    pub(in crate::srcstore) spec: Link,
    pub(super) branch_base: Option<Vec<TreeEntry>>,
}

pub(super) async fn chain(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    request: &ExpandRequest,
) -> Result<Resolution, ApiError> {
    validate_linkrev(request.linkrev.as_deref())?;
    let node = root(state, project, package, &request.srcmd5).await?;
    snapshot_chain(
        state,
        node,
        request.linkrev.as_deref(),
        &mut Guards::default(),
    )
    .await
}

pub(in crate::srcstore) fn validate_linkrev(linkrev: Option<&str>) -> Result<(), ApiError> {
    if let Some(value) = linkrev
        && value != "base"
        && !matches!(TargetRef::parse(value), Ok(TargetRef::Tree(_)))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_linkrev",
            "linkrev must be base or a source checksum",
        ));
    }
    Ok(())
}

pub(in crate::srcstore) async fn snapshot_chain(
    state: &SrcstoreState,
    node: Node,
    linkrev: Option<&str>,
    guards: &mut Guards,
) -> Result<Resolution, ApiError> {
    let mut trace = Trace::default();
    let outcome = walk(state, node, linkrev, Purpose::Published, &mut trace, guards).await?;
    Ok(trace.finish(outcome))
}

pub(in crate::srcstore) async fn snapshot_chain_pure(
    state: &SrcstoreState,
    node: Node,
    linkrev: Option<&str>,
    pins: Option<&[HopPin]>,
    guards: &mut Guards,
) -> Result<Resolution, ApiError> {
    let mut trace = Trace {
        pins: pins.map_or(Pins::Discover, Pins::Replay),
        ..Trace::default()
    };
    let outcome = walk(state, node, linkrev, Purpose::Published, &mut trace, guards).await?;
    if let Some(pins) = pins
        && (!matches!(outcome, Outcome::Ready(_)) || trace.discovered.len() != pins.len())
    {
        return Err(expansion_changed());
    }
    Ok(trace.finish(outcome))
}

pub(super) async fn draft_chain(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    package_id: Option<i64>,
    srcmd5: &SrcMd5,
    entries: &[TreeEntry],
    guards: &mut Guards,
) -> Result<Resolution, ApiError> {
    let node = Node::draft(state, project, package, package_id, srcmd5, entries);
    let mut trace = Trace::default();
    let outcome = walk(state, node, None, Purpose::ServiceDraft, &mut trace, guards).await?;
    Ok(trace.finish(outcome))
}

pub(super) async fn collaboration_chain(
    state: &SrcstoreState,
    preview: &MutationPreview,
    srcmd5: &SrcMd5,
    entries: &[TreeEntry],
    guards: &mut Guards,
) -> Result<Resolution, ApiError> {
    let node = Node::draft(
        state,
        &preview.target.project,
        &preview.target.package,
        None,
        srcmd5,
        entries,
    );
    let mut trace = Trace::default();
    let outcome = walk(
        state,
        node,
        None,
        Purpose::Collaboration(preview),
        &mut trace,
        guards,
    )
    .await?;
    Ok(trace.finish(outcome))
}

async fn walk(
    state: &SrcstoreState,
    mut node: Node,
    linkrev: Option<&str>,
    purpose: Purpose<'_>,
    trace: &mut Trace<'_>,
    guards: &mut Guards,
) -> Result<Outcome, ApiError> {
    let mut pinned = if matches!(purpose, Purpose::Published) {
        let pinned_expansion = node.entries.iter().any(|entry| {
            matches!(
                entry,
                TreeEntry::Pseudo {
                    kind: PseudoEntry::Link,
                    ..
                }
            )
        });
        let pinned = node.unpin(state, guards).await?;
        // An exact pre-service expansion is independent of the root's own
        // run. Selecting the unexpanded revision still waits for that run.
        let pre_service = pinned_expansion
            && node.entries.iter().any(|entry| {
                matches!(
                    entry,
                    TreeEntry::Pseudo {
                        kind: PseudoEntry::Service,
                        ..
                    }
                )
            });
        if !pre_service && let Some(service) = node.resolve_service(state, guards).await? {
            if service.state != ExpandServiceState::Succeeded {
                return Ok(Outcome::ServiceBlocked(service));
            }
            trace.service = Some(service);
        }
        pinned
    } else {
        // This marked tree is the input to its own run and not yet published.
        None
    };
    trace.source = Some((node.rev, node.original_srcmd5().clone()));
    let mut vrev = LinkVRev::new(node.vrev.as_ref());
    let mut seen = HashSet::new();
    let mut links = Vec::new();

    while let Some(entry) = node.entries.iter().find(|entry| entry.name() == "_link") {
        if node.srcmd5.as_str().len() != 32 {
            return Ok(Outcome::LinkError(
                "source links require an MD5 source checksum".to_owned(),
            ));
        }
        if links.len() == MAX_DEPTH {
            return Ok(Outcome::LinkError(format!(
                "package link depth exceeds {MAX_DEPTH}"
            )));
        }
        let workspace = files::Workspace::acquire().await;
        let Some(input) =
            files::read_blob(state, node.location(), entry, files::MAX_TEXT_BYTES).await?
        else {
            return Ok(Outcome::LinkError(
                "_link exceeds the source link size limit".to_owned(),
            ));
        };
        let link = match workspace.compute(move || spec::parse(&input)).await? {
            Ok(link) => link,
            Err(error) if links.is_empty() => return Ok(Outcome::LinkError(error)),
            Err(error) => {
                return Ok(Outcome::LinkError(format!(
                    "{}/{}: {error}",
                    node.project, node.package
                )));
            }
        };
        drop(workspace);

        let project = link.project.clone().unwrap_or_else(|| node.project.clone());
        let package = link.package.as_ref().map_or_else(
            || node.package.clone(),
            |name| PackageName::try_from(name.as_str()).expect("link package was validated"),
        );
        let missingok = link.missingok.is_some();
        let check_access = missingok || (link.package.is_none() && project != node.project);
        let expected = match trace.pins {
            Pins::Replay(pins) => Some(pins.get(links.len()).ok_or_else(expansion_changed)?),
            _ => None,
        };
        let override_revision = linkrev.filter(|_| links.is_empty());
        let revision = match expected.map(|hop| &hop.tree).or(pinned.as_ref()) {
            Some(checksum) => TargetRef::Tree(checksum.clone()),
            None => {
                let declared = link.rev.as_ref().map(|rev| rev.as_str());
                let value = match override_revision {
                    Some("base") => link.baserev.as_ref().map(|rev| rev.as_str()).or(declared),
                    Some(rev) => Some(rev),
                    None => declared,
                };
                match TargetRef::parse(value.unwrap_or("latest")) {
                    Ok(rev) => rev,
                    Err(error) => return Ok(Outcome::LinkError(error)),
                }
            }
        };
        if !seen.insert((project.clone(), package.clone(), revision.clone())) {
            return Ok(Outcome::LinkError("circular package link".to_owned()));
        }

        let target = Target {
            project,
            package,
            revision,
            check_access,
            missingok,
            pinned: expected.is_some() || pinned.is_some(),
        };
        let mut target_node = match target.resolve(state, purpose, guards).await? {
            Ok(node) => node,
            Err(error) => {
                return Ok(Outcome::LinkError(format!(
                    "{}/{}: {error}",
                    target.project, target.package
                )));
            }
        };
        if target_node.srcmd5.as_str().len() != 32 {
            return Ok(Outcome::LinkError(format!(
                "linked package '{}' is strange",
                target.package
            )));
        }
        if let Some(hop) = expected {
            if hop.project != target_node.project
                || hop.package != target_node.package
                || hop.package_id != target_node.id
            {
                return Err(expansion_changed());
            }
        } else if let Some(checksum) = &pinned
            && checksum != &target_node.srcmd5
        {
            return Ok(Outcome::LinkError(format!(
                "{}/{}: linked source tree does not exist",
                target.project, target.package
            )));
        }
        // OBS getrev_local returns no vrev for a checksum (including a
        // baserev selected by linkrev=base). Replaying /LINK is not a selector.
        let by_checksum = expected.is_some()
            || (pinned.is_none() && matches!(target.revision, TargetRef::Tree(_)));
        pinned = target_node.unpin(state, guards).await?;
        let baserev = link
            .baserev
            .as_ref()
            .and_then(|rev| match TargetRef::parse(rev.as_str()) {
                Ok(TargetRef::Tree(checksum)) => Some(checksum),
                _ => None,
            });
        // Resolve success before using a target's link or generated files.
        // Draft inputs may still use the exact original if its service is
        // unavailable, matching OBS's ignoreserviceerrors behavior.
        let service = target_node.resolve_service(state, guards).await?;
        if !matches!(trace.pins, Pins::Untracked) {
            if expected.is_some_and(|hop| hop.tree != target_node.srcmd5) {
                return Err(expansion_changed());
            }
            trace.discovered.push(HopPin {
                project: target_node.project.clone(),
                package: target_node.package.clone(),
                package_id: target_node.id,
                tree: target_node.srcmd5.clone(),
            });
        }
        trace.hops.push(LinkHop {
            project: target_node.project.clone(),
            package: target_node.package.clone(),
            package_id: target_node.id,
            floating: matches!(target.revision, TargetRef::Latest),
            rev: target_node.rev,
            srcmd5: target_node.original_srcmd5().clone(),
            baserev: baserev.clone(),
            missingok,
        });
        if let Some(service) = service {
            let published = service.state == ExpandServiceState::Succeeded;
            if !published && !matches!(purpose, Purpose::ServiceDraft) {
                return Ok(Outcome::ServiceBlocked(service));
            }
            if trace.service.is_none() && (matches!(purpose, Purpose::Published) || !published) {
                trace.service = Some(service);
            }
        }
        let branch_base = if matches!(spec::operations(&link).next(), Some(LinkPatch::Branch)) {
            let Some(base) = &baserev else {
                return Ok(Outcome::LinkError("baserev is not srcmd5".to_owned()));
            };
            // A missing exact tree may be registered later without moving the
            // target head. Resolve it before computing cacheable work.
            match load_branch_base(state, target_node.id, base, guards).await? {
                Ok(entries) => Some(entries),
                Err(error) => return Ok(Outcome::LinkError(error)),
            }
        } else {
            None
        };
        let target_vrev = if by_checksum {
            None
        } else {
            target_node.vrev.as_ref()
        };
        vrev.push(target_vrev, link.vrev.as_ref(), spec::cicount(&link));
        if by_checksum && pinned.is_some() {
            // OBS stops at an expanded tree. Keep walking for access checks
            // and hop metadata without counting its inner revisions.
            vrev.freeze();
        }
        links.push(ResolvedLink {
            local: node,
            spec: link,
            branch_base,
        });
        node = target_node;
    }

    Ok(Outcome::Ready(Chain {
        links,
        leaf: node,
        vrev: vrev.finish(),
    }))
}

async fn load_branch_base(
    state: &SrcstoreState,
    target_id: Option<i64>,
    base: &SrcMd5,
    guards: &mut Guards,
) -> Result<Result<Vec<TreeEntry>, String>, ApiError> {
    if base == &tree_digest(&[]) {
        return Ok(Ok(Vec::new()));
    }
    if let Some(target_id) = target_id {
        guards.exact_tree(target_id, base);
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        if let Some(entries) = PgSources
            .get_tree(&mut conn, target_id, base)
            .await
            .map_err(database_error)?
        {
            if entries.iter().any(|entry| entry.name() == "_link") {
                return Ok(Err("baserev is link".to_owned()));
            }
            return Ok(Ok(entries));
        }
        guards.missing_tree(target_id, base);
    }
    Ok(Err(format!("baserev {base} does not exist")))
}

pub(super) async fn root(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    srcmd5: &SrcMd5,
) -> Result<Node, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let project_row = PgProjects
        .get_by_name(&mut conn, project)
        .await
        .map_err(database_error)?;
    let project_row = state.require_owner(project_row)?;
    let package_row = PgPackages
        .get_by_name(&mut conn, project_row.id, package)
        .await
        .map_err(database_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "package_not_found",
                "source package not found",
            )
        })?;
    let entries = PgSources
        .get_tree(&mut conn, package_row.id, srcmd5)
        .await
        .map_err(database_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "tree_not_found",
                "source tree not found",
            )
        })?;
    let revision = PgSources
        .get_revision(&mut conn, package_row.id, RevisionSelector::SrcMd5(srcmd5))
        .await
        .map_err(database_error)?;
    Ok(Node::new(
        project.clone(),
        package.clone(),
        Some(package_row.id),
        project_row.src_shard_id,
        srcmd5.clone(),
        entries,
        revision,
    ))
}

pub(super) async fn root_pure(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    srcmd5: &SrcMd5,
    pin: Option<&ExpansionPin>,
    guards: &mut Guards,
) -> Result<Node, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let id = snapshot::lookup_package_exact(&mut conn, project, package, guards).await?;
    if pin.is_some_and(|pin| Some(pin.package_id) != id || &pin.srcmd5 != srcmd5) {
        return Err(expansion_changed());
    }
    let project_row = state.require_owner(guards.project_identity(project).cloned())?;
    let id = id.ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "package_not_found",
            "source package not found",
        )
    })?;
    let mut entries = PgSources
        .get_tree(&mut conn, id, srcmd5)
        .await
        .map_err(database_error)?
        .ok_or_else(|| {
            if pin.is_some() {
                expansion_changed()
            } else {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "tree_not_found",
                    "source tree not found",
                )
            }
        })?;
    let mut digest = srcmd5.clone();
    if let Some(pin) = pin
        && pin.xsrcmd5 != digest
        && digest_marker(&entries, PseudoEntry::Service).is_some()
        && let Some(expanded) = PgSources
            .get_tree(&mut conn, id, &pin.xsrcmd5)
            .await
            .map_err(database_error)?
        && digest_marker(&expanded, PseudoEntry::Link).is_some()
        && digest_marker(&expanded, PseudoEntry::Local).as_ref() == Some(srcmd5)
    {
        // A published pre-service expansion is an immutable snapshot of the
        // marked input, not a request to use the service's eventual output.
        entries = expanded;
        digest = pin.xsrcmd5.clone();
    }
    let selector = Selection::Tree(digest.clone());
    let input = snapshot::read_revision(&mut conn, id, &selector).await?;
    guards.revision(id, &selector, &input);
    Ok(Node::new(
        project.clone(),
        package.clone(),
        Some(id),
        project_row.src_shard_id,
        digest,
        entries,
        input.revision,
    ))
}

struct Target {
    project: ProjectName,
    package: PackageName,
    revision: TargetRef,
    check_access: bool,
    missingok: bool,
    pinned: bool,
}

impl Target {
    async fn resolve(
        &self,
        state: &SrcstoreState,
        purpose: Purpose<'_>,
        guards: &mut Guards,
    ) -> Result<Result<Node, String>, ApiError> {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let shadow = match purpose {
            Purpose::Collaboration(preview)
                if preview.target.package == self.package
                    && (preview.package_id.is_none()
                        || matches!(self.revision, TargetRef::Latest)) =>
            {
                Some(&preview.target.project)
            }
            _ => None,
        };
        let mut shadowed = false;
        let rows = snapshot::lookup_package_until(
            &mut conn,
            &self.project,
            &self.package,
            guards,
            |project| {
                shadowed = shadow == Some(project);
                shadowed
            },
        )
        .await?;
        // A new package also shadows inherited packages selected by an exact revision.
        if shadowed {
            return Ok(Err("circular package link".to_owned()));
        }
        if self.check_access {
            let project_flags = guards.project_flags(&self.project);
            let (physical_flags, package_flags) =
                rows.as_ref().map_or((&[][..], &[][..]), |rows| {
                    (
                        rows.project_meta.children.flags.as_slice(),
                        rows.package_meta.children.flags.as_slice(),
                    )
                });
            let permits = |kind| {
                (rows
                    .as_ref()
                    .is_some_and(|rows| rows.project.name == self.project)
                    || allowed(project_flags, &[], kind))
                    && allowed(physical_flags, package_flags, kind)
            };
            if !permits(FlagKind::SourceAccess) {
                return Ok(Err("source access denied".to_owned()));
            }
            if !permits(FlagKind::Access) {
                return Ok(Err(format!("package '{}' does not exist", self.package)));
            }
        }
        let Some(rows) = rows else {
            return Ok(if self.missingok {
                Ok(Node::empty(
                    self.project.clone(),
                    self.package.clone(),
                    state.shard().id.0,
                ))
            } else if guards.has_project(&self.project) {
                Err(format!("package '{}' does not exist", self.package))
            } else {
                Err(format!("project '{}' does not exist", self.project))
            });
        };
        let selector = match &self.revision {
            TargetRef::Latest => Selection::Latest,
            TargetRef::Number(rev) => Selection::Number(*rev),
            TargetRef::Tree(srcmd5) => Selection::Tree(srcmd5.clone()),
        };
        Ok(
            selected_node(&mut conn, &rows, &selector, guards, self.pinned)
                .await?
                .ok_or_else(|| match selector {
                    Selection::Number(_) => "no such revision".to_owned(),
                    _ => "linked source tree does not exist".to_owned(),
                }),
        )
    }
}

pub(in crate::srcstore) async fn selected_node(
    conn: &mut PgConnection,
    rows: &PackageRows,
    selection: &Selection,
    guards: &mut Guards,
    pinned: bool,
) -> Result<Option<Node>, ApiError> {
    let id = rows.package.id;
    let input = snapshot::read_revision(conn, id, selection).await?;
    guards.revision(id, selection, &input);
    let Some(srcmd5) = input.srcmd5 else {
        return Ok(None);
    };
    let entries = if input.revision.is_none()
        && srcmd5 == tree_digest(&[])
        && (pinned || !matches!(selection, Selection::Tree(_)))
    {
        Vec::new()
    } else {
        let Some(entries) = PgSources
            .get_tree(conn, id, &srcmd5)
            .await
            .map_err(database_error)?
        else {
            return if input.revision.is_some() {
                Err(corrupt_tree("revision points to a missing tree"))
            } else {
                guards.missing_tree(id, &srcmd5);
                Ok(None)
            };
        };
        entries
    };
    let is_upload = input.upload.is_some();
    let head = if is_upload {
        input.revision.as_ref().map(|revision| revision.rev)
    } else {
        None
    };
    let mut node = Node::new(
        rows.project.name.clone(),
        rows.package.name.clone(),
        Some(id),
        rows.project.src_shard_id,
        srcmd5,
        entries,
        if is_upload { None } else { input.revision },
    );
    node.is_upload = is_upload;
    node.head = head;
    Ok(Some(node))
}

// Source-wide checks have neither a repository nor an architecture. A local
// package rule overrides the project default only if it matches that scope.
fn allowed(project: &[FlagSpec], package: &[FlagSpec], kind: FlagKind) -> bool {
    fn setting(flags: &[FlagSpec], kind: FlagKind) -> Option<FlagState> {
        flags.iter().find_map(|flag| {
            (flag.kind == kind && flag.repository.is_none() && flag.arch.is_none())
                .then_some(flag.state)
        })
    }
    setting(package, kind)
        .or_else(|| setting(project, kind))
        .is_none_or(|state| state == FlagState::Enable)
}
