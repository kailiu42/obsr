use std::collections::HashSet;

use axum::http::StatusCode;
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_model::types::{FlagKind, FlagState, PackageName, ProjectName, Rev, SrcMd5, VRev};
use obsr_model::xml::{Link, link::LinkPatch};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{ExpandRequest, LinkHop};

use super::{
    SrcstoreState, corrupt_tree, database_error, digest_marker, expanded_error_markers, files,
};
use crate::link::spec::{self, TargetRef};
use crate::manifest::{link_digest, tree_digest};
use crate::revision::LinkVRev;

const MAX_DEPTH: usize = 64;

pub(super) struct Node {
    pub(super) project: ProjectName,
    pub(super) package: PackageName,
    pub(super) id: Option<i64>,
    pub(super) srcmd5: SrcMd5,
    pub(super) entries: Vec<TreeEntry>,
    rev: Option<Rev>,
    vrev: Option<VRev>,
}

impl Node {
    fn new(
        project: ProjectName,
        package: PackageName,
        id: Option<i64>,
        srcmd5: SrcMd5,
        entries: Vec<TreeEntry>,
        revision: Option<SourceRevision>,
    ) -> Self {
        let (rev, vrev) = revision.map_or((None, None), |rev| (Some(rev.rev), rev.vrev));
        Self {
            project,
            package,
            id,
            srcmd5,
            entries,
            rev,
            vrev,
        }
    }

    fn empty(project: ProjectName, package: PackageName, id: Option<i64>) -> Self {
        Self::new(project, package, id, tree_digest(&[]), Vec::new(), None)
    }

    async fn unpin(&mut self, state: &SrcstoreState) -> Result<Option<SrcMd5>, ApiError> {
        let (inner, local) = if let Some(inner) = digest_marker(&self.entries, PseudoEntry::Link) {
            let local = digest_marker(&self.entries, PseudoEntry::Local)
                .ok_or_else(|| corrupt_tree("stored /LINK has no matching /LOCAL"))?;
            (inner, local)
        } else if let [entry @ TreeEntry::File { name, .. }] = self.entries.as_slice()
            && name.as_str() == "_linkerror"
            && tree_digest(&self.entries) != self.srcmd5
        {
            expanded_error_markers(state, &self.package, entry).await?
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
        let revision = PgSources
            .get_revision(&mut conn, id, RevisionSelector::SrcMd5(&local))
            .await
            .map_err(database_error)?;
        (self.rev, self.vrev) = revision.map_or((None, None), |rev| (Some(rev.rev), rev.vrev));
        self.srcmd5 = local;
        Ok(Some(inner))
    }
}

pub(super) struct Chain {
    pub(super) links: Vec<ResolvedLink>,
    pub(super) leaf: Node,
    pub(super) hops: Vec<LinkHop>,
    pub(super) vrev: Option<VRev>,
}

pub(super) struct ResolvedLink {
    pub(super) local: Node,
    pub(super) spec: Link,
    pub(super) branch_base: Option<Vec<TreeEntry>>,
}

pub(super) async fn chain(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    request: &ExpandRequest,
) -> Result<Result<Chain, String>, ApiError> {
    if let Some(value) = request.linkrev.as_deref()
        && value != "base"
        && !matches!(TargetRef::parse(value), Ok(TargetRef::Tree(_)))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_linkrev",
            "linkrev must be base or a source checksum",
        ));
    }
    let mut node = root(state, project, package, &request.srcmd5).await?;
    let mut pinned = node.unpin(state).await?;
    let mut vrev = LinkVRev::new(node.vrev.as_ref());
    let mut seen = HashSet::new();
    let mut links = Vec::new();
    let mut hops = Vec::new();

    while let Some(entry) = node.entries.iter().find(|entry| entry.name() == "_link") {
        if node.srcmd5.as_str().len() != 32 {
            return Ok(Err("source links require an MD5 source checksum".to_owned()));
        }
        if links.len() == MAX_DEPTH {
            return Ok(Err(format!("package link depth exceeds {MAX_DEPTH}")));
        }
        let workspace = files::Workspace::acquire().await;
        let Some(input) = files::read_blob(
            state,
            &node.package,
            entry,
            files::MAX_TEXT_BYTES,
            &workspace,
        )
        .await?
        else {
            return Ok(Err("_link exceeds the source link size limit".to_owned()));
        };
        let link = match workspace.compute(move || spec::parse(&input)).await? {
            Ok(link) => link,
            Err(error) if links.is_empty() => return Ok(Err(error)),
            Err(error) => return Ok(Err(format!("{}/{}: {error}", node.project, node.package))),
        };
        drop(workspace);

        let project = link.project.clone().unwrap_or_else(|| node.project.clone());
        let package = link.package.as_ref().map_or_else(
            || node.package.clone(),
            |name| PackageName::try_from(name.as_str()).expect("link package was validated"),
        );
        let missingok = link.missingok.is_some();
        let check_access = missingok || (link.package.is_none() && project != node.project);
        let override_revision = request.linkrev.as_deref().filter(|_| links.is_empty());
        let revision = match pinned.as_ref() {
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
                    Err(error) => return Ok(Err(error)),
                }
            }
        };
        if !seen.insert((project.clone(), package.clone(), revision.clone())) {
            return Ok(Err("circular package link".to_owned()));
        }

        let target = Target {
            project,
            package,
            revision,
            check_access,
            missingok,
            pinned: pinned.is_some(),
        };
        let mut target_node = match target.resolve(state).await? {
            Ok(node) => node,
            Err(error) => {
                return Ok(Err(format!(
                    "{}/{}: {error}",
                    target.project, target.package
                )));
            }
        };
        if target_node.srcmd5.as_str().len() != 32 {
            return Ok(Err(format!(
                "linked package '{}' is strange",
                target.package
            )));
        }
        if let Some(checksum) = &pinned
            && checksum != &target_node.srcmd5
        {
            return Ok(Err(format!(
                "{}/{}: linked source tree does not exist",
                target.project, target.package
            )));
        }
        // OBS getrev_local returns no vrev for a checksum (including a
        // baserev selected by linkrev=base). Replaying /LINK is not a selector.
        let by_checksum = pinned.is_none() && matches!(target.revision, TargetRef::Tree(_));
        pinned = target_node.unpin(state).await?;
        let baserev = link
            .baserev
            .as_ref()
            .and_then(|rev| match TargetRef::parse(rev.as_str()) {
                Ok(TargetRef::Tree(checksum)) => Some(checksum),
                _ => None,
            });
        let branch_base = if matches!(spec::operations(&link).next(), Some(LinkPatch::Branch)) {
            let Some(base) = &baserev else {
                return Ok(Err("baserev is not srcmd5".to_owned()));
            };
            // A missing exact tree may be registered later without moving the
            // target head. Resolve it before computing cacheable work.
            match load_branch_base(state, target_node.id, base).await? {
                Ok(entries) => Some(entries),
                Err(error) => return Ok(Err(error)),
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
        hops.push(LinkHop {
            project: target_node.project.clone(),
            package: target_node.package.clone(),
            rev: target_node.rev,
            srcmd5: target_node.srcmd5.clone(),
            baserev,
            missingok,
        });
        links.push(ResolvedLink {
            local: node,
            spec: link,
            branch_base,
        });
        node = target_node;
    }

    Ok(Ok(Chain {
        links,
        leaf: node,
        hops,
        vrev: vrev.finish(),
    }))
}

async fn load_branch_base(
    state: &SrcstoreState,
    target_id: Option<i64>,
    base: &SrcMd5,
) -> Result<Result<Vec<TreeEntry>, String>, ApiError> {
    if base == &tree_digest(&[]) {
        return Ok(Ok(Vec::new()));
    }
    if let Some(target_id) = target_id {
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
    }
    Ok(Err(format!("baserev {base} does not exist")))
}

async fn root(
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
        srcmd5.clone(),
        entries,
        revision,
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
    async fn resolve(&self, state: &SrcstoreState) -> Result<Result<Node, String>, ApiError> {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let project = PgProjects
            .get_by_name(&mut conn, &self.project)
            .await
            .map_err(database_error)?;
        let Some(project) = project else {
            return Ok(self.missing(|| format!("project '{}' does not exist", self.project)));
        };
        let package = PgPackages
            .get_by_name(&mut conn, project.id, &self.package)
            .await
            .map_err(database_error)?;
        if self.check_access {
            let project_meta = PgProjects
                .load_meta(&mut conn, project.id)
                .await
                .map_err(database_error)?;
            let package_meta = match &package {
                Some(package) => Some(
                    PgPackages
                        .load_meta(&mut conn, package.id)
                        .await
                        .map_err(database_error)?,
                ),
                None => None,
            };
            let project_flags = &project_meta.children.flags;
            let package_flags = package_meta
                .as_ref()
                .map_or(&[][..], |meta| &meta.children.flags);
            if !allowed(project_flags, package_flags, FlagKind::SourceAccess) {
                return Ok(Err("source access denied".to_owned()));
            }
            if !allowed(project_flags, package_flags, FlagKind::Access) {
                return Ok(Err(format!("package '{}' does not exist", self.package)));
            }
        }
        if project.src_shard_id != state.shard().id.0 {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "cross_shard_link_unsupported",
                "linked project belongs to another source shard",
            ));
        }
        let Some(package) = package else {
            return Ok(self.missing(|| format!("package '{}' does not exist", self.package)));
        };
        let id = package.id;
        let selector = match &self.revision {
            TargetRef::Latest => RevisionSelector::Latest,
            TargetRef::Number(rev) if rev.get() == 0 => return Ok(Ok(self.empty(Some(id)))),
            TargetRef::Number(rev) => RevisionSelector::Number(*rev),
            TargetRef::Tree(srcmd5) => RevisionSelector::SrcMd5(srcmd5),
        };
        let revision = PgSources
            .get_revision(&mut conn, id, selector)
            .await
            .map_err(database_error)?;
        let srcmd5 = match (&self.revision, &revision) {
            (TargetRef::Tree(srcmd5), _) => srcmd5,
            (_, Some(revision)) => &revision.srcmd5,
            (TargetRef::Latest, None) => return Ok(Ok(self.empty(Some(id)))),
            (TargetRef::Number(_), None) => return Ok(Err("no such revision".to_owned())),
        };
        let entries = PgSources
            .get_tree(&mut conn, id, srcmd5)
            .await
            .map_err(database_error)?;
        let Some(entries) = entries else {
            if revision.is_some() {
                return Err(corrupt_tree("revision points to a missing tree"));
            }
            if self.pinned && srcmd5 == &tree_digest(&[]) {
                return Ok(Ok(self.empty(Some(id))));
            }
            return Ok(Err("linked source tree does not exist".to_owned()));
        };
        Ok(Ok(Node::new(
            self.project.clone(),
            self.package.clone(),
            Some(id),
            srcmd5.clone(),
            entries,
            revision,
        )))
    }

    fn empty(&self, id: Option<i64>) -> Node {
        Node::empty(self.project.clone(), self.package.clone(), id)
    }

    fn missing(&self, error: impl FnOnce() -> String) -> Result<Node, String> {
        if self.missingok {
            Ok(self.empty(None))
        } else {
            Err(error())
        }
    }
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
