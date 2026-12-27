use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};

use axum::{
    Extension,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt, TryStreamExt, stream};
use md5::{Digest, Md5 as Md5Hasher};
use obsr_backend::ResultQuery;
use obsr_db::{
    build::prpa_state::PackageStatus,
    source::{
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectError, ProjectRepository},
        scm,
    },
    yocto::views::{self, TargetStatus, UnitFilter},
};
use obsr_model::{
    types::{Arch, Md5, MultibuildName, PackageCode, ProjectName, Prpa, RepoName, RepoStateCode},
    xml::{
        self, BinaryList, BuildStatus, ResultList,
        result::{RepositoryResult, ResultEntry, ResultSummary, StatusCount},
    },
};
use sqlx::PgConnection;

use super::{
    binaries::binary_file,
    query::{Query, unsupported},
};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, Subject},
    build::{BuildReads, access, reads, yocto},
    error::ApiError,
    source::invalid,
    xml::BACKEND_XML_CONTENT_TYPE,
};

const OLDSTATE_WAIT: Duration = Duration::from_secs(55);
const READ_CONCURRENCY: usize = 8;

pub(crate) async fn get(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("project"))?;
    let project_id = access::results(&state, &subject, &project).await?;
    let q = Query::parse(
        raw.as_deref(),
        &["oldstate"],
        &["package", "repository", "arch", "code", "view"],
        &["lastbuild", "multibuild", "locallink"],
    )?;
    let oldstate = q
        .one("oldstate")
        .map(|value| value.parse::<Md5>().map_err(|_| invalid("oldstate")))
        .transpose()?;
    let filter = Filter::new(project, &q)?;
    let (current, composition) = filter.render(&state, &principal, project_id).await?;
    let Some(oldstate) = oldstate.filter(|old| *old == current.state) else {
        return Ok(current.into_response());
    };
    let Ok(_permit) = state.result_slots.try_acquire() else {
        return Ok(current.into_response());
    };

    let updated = tokio::select! {
        () = state.build_shutdown.cancelled() => None,
        () = tokio::time::sleep(OLDSTATE_WAIT) => None,
        result = wait_for_change(&state, &subject, &principal, &filter, &oldstate) => result?,
    };
    let rendered = match updated {
        Some(updated) => updated,
        // A policy or plan change may not have published a scheduler wakeup.
        // Never return an earlier authorized composition snapshot on timeout.
        None if composition => {
            let project_id = access::results(&state, &subject, &filter.backend.project).await?;
            filter.render(&state, &principal, project_id).await?.0
        }
        None => current,
    };
    Ok(rendered.into_response())
}

async fn wait_for_change(
    state: &AppState,
    subject: &Subject,
    principal: &Principal,
    filter: &Filter,
    oldstate: &Md5,
) -> Result<Option<Rendered>, ApiError> {
    let project = &filter.backend.project;
    let mut subscription = state.hub.subscribe(state, project.as_str()).await?;
    loop {
        // Subscribe before reading again so a refresh during the initial read
        // or subscription setup cannot leave a matching oldstate asleep.
        let project_id = access::results(state, subject, project).await?;
        let (updated, _) = filter.render(state, principal, project_id).await?;
        if updated.state != *oldstate {
            return Ok(Some(updated));
        }
        drop(updated);
        if subscription.changed().await.is_none() {
            return Ok(None);
        }
    }
}

struct Filter {
    backend: ResultQuery,
    repositories: Vec<RepoName>,
    arches: Vec<Arch>,
    expand_flavors: bool,
    views: Views,
}

impl Filter {
    fn new(project: ProjectName, q: &Query) -> Result<Self, ApiError> {
        let repositories: Vec<RepoName> = names(q.many("repository"), "repository")?;
        let arches: Vec<Arch> = names(q.many("arch"), "arch")?;
        let mut backend = ResultQuery::new(project);
        if let [repository] = repositories.as_slice() {
            backend.repository = Some(repository.clone());
        }
        if let [arch] = arches.as_slice() {
            backend.arch = Some(arch.clone());
        }
        backend.packages = names(q.many("package"), "package")?;
        backend.codes = q
            .many("code")
            .iter()
            .map(|code| PackageCode::from(code.as_str()))
            .collect();
        backend.lastbuild = q.flag("lastbuild");
        let views = Views::new(q.many("view"))?;
        backend.versrel = views.versrel;
        // Accept locallink for osc compatibility; there is no reverse link index.
        let expand_flavors = q.flag("multibuild") && !backend.packages.is_empty();
        Ok(Self {
            backend,
            repositories,
            arches,
            expand_flavors,
            views,
        })
    }

    async fn render(
        &self,
        state: &AppState,
        principal: &Principal,
        project_id: i64,
    ) -> Result<(Rendered, bool), ApiError> {
        if let Some((mut tx, targets)) = yocto::result_targets(
            state,
            principal,
            &self.backend.project,
            &self.repositories,
            &self.arches,
        )
        .await?
        {
            let result = self.composition(&mut tx, targets).await?;
            tx.commit().await.map_err(ApiError::internal)?;
            Ok((result, true))
        } else {
            let result = self
                .render_ordinary(state, project_id, reads(state)?)
                .await?;
            Ok((result, false))
        }
    }

    async fn composition(
        &self,
        conn: &mut PgConnection,
        targets: Vec<TargetStatus>,
    ) -> Result<Rendered, ApiError> {
        if self.backend.lastbuild {
            return Err(unsupported("Yocto lastbuild results"));
        }
        if self.views.binarylist {
            return Err(unsupported("Yocto binarylist results"));
        }
        let mut results = Vec::with_capacity(targets.len());
        let requested: BTreeSet<_> = self.backend.packages.iter().collect();
        let mut found = BTreeSet::new();
        for target in targets {
            let mut entries = Vec::new();
            let installed = target.installed.map(|plan| plan.id);
            if let Some(plan) = installed {
                if !self.expand_flavors && !requested.is_empty() {
                    for &name in &requested {
                        if let Some(row) = views::unit(conn, plan, name)
                            .await
                            .map_err(ApiError::internal)?
                        {
                            found.insert(name);
                            self.push_unit(&mut entries, row.unit, row.status);
                        }
                    }
                } else {
                    let mut page = UnitFilter {
                        status: None,
                        root: None,
                        after: None,
                        limit: views::MAX_PAGE,
                    };
                    loop {
                        let units = views::units(conn, plan, &page)
                            .await
                            .map_err(ApiError::internal)?
                            .unwrap_or_default();
                        let done = units.len() < page.limit as usize;
                        if !done {
                            page.after = units.last().map(|unit| unit.unit.clone());
                        }
                        for row in units {
                            let exact = requested.get(&row.unit).copied();
                            let base = row.unit.as_str().split_once(':').and_then(|(base, _)| {
                                requested.iter().find(|name| name.as_str() == base).copied()
                            });
                            if let Some(name) = exact {
                                found.insert(name);
                            }
                            if let Some(name) = base {
                                found.insert(name);
                            }
                            if requested.is_empty() || exact.is_some() || base.is_some() {
                                self.push_unit(&mut entries, row.unit, row.status);
                            }
                        }
                        if done {
                            break;
                        }
                    }
                }
            }
            let checkpoint = target
                .prpa
                .filter(|row| installed.is_some() && row.plan_id == installed);
            let (code, dirty, details) = checkpoint
                .map_or((RepoStateCode::Unknown, None, None), |row| {
                    (row.state, row.dirty.then_some(true), row.details)
                });
            results.push(RepositoryResult {
                project: self.backend.project.clone(),
                repository: target.repository,
                arch: target.target.arch,
                state: Some(code.clone()),
                code: Some(code),
                details,
                dirty,
                scm_sync: None,
                scm_info: None,
                entries,
            });
        }
        if !results.is_empty() && found.len() < requested.len() {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_unit",
                "Unit not found",
            ));
        }
        let cursor = result_state(&results);
        for result in &mut results {
            self.views.finish(result, Vec::new());
        }
        Rendered::new(
            ResultList {
                results,
                ..ResultList::default()
            },
            cursor,
        )
    }

    fn push_unit(
        &self,
        entries: &mut Vec<ResultEntry>,
        unit: MultibuildName,
        status: Option<PackageStatus>,
    ) {
        let (code, details) = status.map_or((PackageCode::Unknown, None), |s| (s.code, s.details));
        if matches_filter(&self.backend.codes, &code) {
            entries.push(ResultEntry::Status(BuildStatus {
                package: Some(unit),
                code: Some(code),
                details: details.into_iter().collect(),
                ..BuildStatus::default()
            }));
        }
    }

    async fn render_ordinary(
        &self,
        state: &AppState,
        project_id: i64,
        reads: &dyn BuildReads,
    ) -> Result<Rendered, ApiError> {
        let source = {
            let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
            if !self.preflight(&mut conn, project_id).await? {
                return Rendered::new(ResultList::default(), result_state(&[]));
            }
            scm::find_source(&mut conn, project_id, None)
                .await
                .map_err(ApiError::internal)?
        };
        let mut results = if self.expand_flavors {
            self.multibuild(reads).await?
        } else {
            let mut results = reads.status(&self.backend).await?;
            self.retain_targets(&mut results);
            results
        };
        let cursor = result_state(&results.results);
        for result in &mut results.results {
            // Only the exact, authorized project registration applies.
            let source = source
                .as_ref()
                .filter(|_| result.project == self.backend.project);
            result.scm_sync = source.map(|source| source.url.as_str().to_owned());
            result.scm_info = source
                .and_then(|source| source.current_commit.as_ref())
                .map(|commit| commit.as_str().to_owned());
            self.views.apply(result, reads).await?;
        }
        Rendered::new(results, cursor)
    }

    async fn preflight(&self, conn: &mut PgConnection, project_id: i64) -> Result<bool, ApiError> {
        let select_targets = !self.repositories.is_empty() || !self.arches.is_empty();
        if !select_targets && self.backend.packages.is_empty() {
            return Ok(true);
        }
        let has_targets = if select_targets {
            let meta =
                PgProjects
                    .load_meta(conn, project_id)
                    .await
                    .map_err(|error| match error {
                        ProjectError::NotFound => {
                            Denial::UnknownProject(self.backend.project.clone()).into()
                        }
                        other => ApiError::internal(other),
                    })?;
            let repositories = &meta.children.repositories;
            for name in &self.repositories {
                if !repositories.iter().any(|repo| &repo.name == name) {
                    return Err(ApiError::new(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        format!("unknown repository '{name}'"),
                    ));
                }
            }
            repositories.iter().any(|repo| {
                matches_filter(&self.repositories, &repo.name)
                    && repo
                        .architectures
                        .iter()
                        .any(|arch| matches_filter(&self.arches, arch))
            })
        } else {
            true
        };
        let mut checked = BTreeSet::new();
        for requested in &self.backend.packages {
            let source = access::source_package(requested)?;
            if checked.contains(&source) {
                continue;
            }
            if PgPackages
                .get_by_name(conn, project_id, &source)
                .await
                .map_err(ApiError::internal)?
                .is_none()
            {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "unknown_package",
                    format!("unknown package '{requested}'"),
                ));
            }
            checked.insert(source);
        }
        Ok(has_targets)
    }

    fn retain_targets(&self, results: &mut ResultList) {
        results.results.retain(|result| {
            matches_filter(&self.repositories, &result.repository)
                && matches_filter(&self.arches, &result.arch)
        });
    }

    async fn multibuild(&self, reads: &dyn BuildReads) -> Result<ResultList, ApiError> {
        // Discover flavors before applying the code filter, since a filtered-out
        // base package still selects its matching flavors on that target.
        let mut discovery = ResultQuery::new(self.backend.project.clone());
        discovery.repository.clone_from(&self.backend.repository);
        discovery.arch.clone_from(&self.backend.arch);
        discovery.versrel = self.backend.versrel;
        let mut results = reads.status(&discovery).await?;
        self.retain_targets(&mut results);
        let requested: BTreeSet<&str> = self
            .backend
            .packages
            .iter()
            .map(MultibuildName::as_str)
            .collect();
        if self.backend.lastbuild {
            // Use the facade to resolve historical results, including a
            // requested package missing from the current target snapshot.
            let targets = stream::iter(results.results.into_iter().map(|target| {
                let selected = target.entries.iter().filter_map(|entry| {
                    let package = status_package(entry)?;
                    let name = package.as_str();
                    (!requested.contains(name) && is_flavor_of(name, &requested)).then_some(package)
                });
                let packages = self
                    .backend
                    .packages
                    .iter()
                    .chain(selected)
                    .cloned()
                    .collect();
                let codes = self.backend.codes.clone();
                async move {
                    let mut query = ResultQuery::new(target.project);
                    query.repository = Some(target.repository);
                    query.arch = Some(target.arch);
                    query.packages = packages;
                    query.codes = codes;
                    query.lastbuild = true;
                    query.versrel = self.backend.versrel;
                    reads.status(&query).await
                }
            }))
            .buffered(READ_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await?;
            results.results = targets.into_iter().flat_map(|list| list.results).collect();
        } else {
            for target in &mut results.results {
                target.entries.retain(|entry| {
                    status_package(entry).is_some_and(|package| {
                        requested.contains(package.as_str())
                            || is_flavor_of(package.as_str(), &requested)
                    })
                });
                for package in &self.backend.packages {
                    if !target
                        .entries
                        .iter()
                        .any(|entry| status_package(entry) == Some(package))
                    {
                        target.entries.push(ResultEntry::Status(BuildStatus {
                            package: Some(package.clone()),
                            code: Some(PackageCode::Unknown),
                            ..BuildStatus::default()
                        }));
                    }
                }
                target.entries.retain(|entry| match entry {
                    ResultEntry::Status(status) => status
                        .code
                        .as_ref()
                        .is_some_and(|code| matches_filter(&self.backend.codes, code)),
                    _ => false,
                });
                target
                    .entries
                    .sort_unstable_by(|a, b| status_package(a).cmp(&status_package(b)));
            }
        }
        Ok(results)
    }
}

fn names<T: std::str::FromStr>(values: &[String], name: &'static str) -> Result<Vec<T>, ApiError> {
    values
        .iter()
        .map(|value| value.parse().map_err(|_| invalid(name)))
        .collect()
}

fn matches_filter<T: PartialEq>(filter: &[T], value: &T) -> bool {
    filter.is_empty() || filter.contains(value)
}

fn status_package(entry: &ResultEntry) -> Option<&MultibuildName> {
    match entry {
        ResultEntry::Status(status) => status.package.as_ref(),
        _ => None,
    }
}

fn is_flavor_of(name: &str, requested: &BTreeSet<&str>) -> bool {
    name.split_once(':')
        .is_some_and(|(base, _)| requested.contains(base))
}

struct Views {
    status: bool,
    versrel: bool,
    summary: bool,
    binarylist: bool,
}

impl Views {
    fn new(values: &[String]) -> Result<Self, ApiError> {
        let mut views = Self {
            status: values.is_empty(),
            versrel: false,
            summary: false,
            binarylist: false,
        };
        for name in values {
            match name.as_str() {
                "status" => views.status = true,
                "versrel" => {
                    views.versrel = true;
                    views.status = true;
                }
                "summary" => views.summary = true,
                "binarylist" => views.binarylist = true,
                _ => return Err(unsupported(&format!("view '{name}'"))),
            }
        }
        Ok(views)
    }

    async fn apply(
        &self,
        target: &mut RepositoryResult,
        reads: &dyn BuildReads,
    ) -> Result<(), ApiError> {
        if target.state.is_none() {
            target.state.clone_from(&target.code);
        }
        let binaries = if self.binarylist {
            let prpa = Prpa::new(
                target.project.clone(),
                target.repository.clone(),
                target.arch.clone(),
            );
            let packages = target.entries.iter().filter_map(status_package).cloned();
            let prpa = &prpa;
            stream::iter(packages.map(|package| async move {
                let files = reads.list_binaries(prpa, &package).await?;
                Ok::<_, ApiError>(ResultEntry::BinaryList(BinaryList {
                    package: Some(package),
                    binaries: files.into_iter().map(|row| binary_file(row.file)).collect(),
                }))
            }))
            .buffered(READ_CONCURRENCY)
            .try_collect()
            .await?
        } else {
            Vec::new()
        };
        self.finish(target, binaries);
        Ok(())
    }

    fn finish(&self, target: &mut RepositoryResult, binaries: Vec<ResultEntry>) {
        let summary = self.summary.then(|| summarize(&target.entries));
        if self.status {
            target
                .entries
                .retain(|entry| matches!(entry, ResultEntry::Status(_)));
        } else {
            target.entries.clear();
        }
        target.entries.extend(binaries);
        target.entries.extend(summary.map(ResultEntry::Summary));
    }
}

fn summarize(entries: &[ResultEntry]) -> ResultSummary {
    let mut counts = HashMap::new();
    for entry in entries {
        if let ResultEntry::Status(status) = entry
            && let Some(code) = &status.code
        {
            *counts.entry(code).or_insert(0) += 1;
        }
    }
    let mut counts: Vec<_> = counts
        .into_iter()
        .map(|(code, count)| StatusCount {
            code: code.clone(),
            count,
        })
        .collect();
    counts.sort_unstable_by(|a, b| summary_order(&a.code).cmp(&summary_order(&b.code)));
    ResultSummary { counts }
}

fn summary_order(code: &PackageCode) -> (u8, &str) {
    let rank = match code {
        PackageCode::Succeeded => 0,
        PackageCode::Failed => 1,
        PackageCode::Unresolvable => 2,
        PackageCode::Broken => 3,
        PackageCode::Scheduled => 4,
        _ => 5,
    };
    (rank, code.as_str())
}

// OBS bs_repserver::getresult fingerprints filtered targets and statuses in
// response order, before view selection. MD5 is only a polling cursor.
fn result_state(results: &[RepositoryResult]) -> Md5 {
    let mut hash = Md5Hasher::new();
    for target in results {
        hash.update(target.project.as_str());
        hash.update(b"/");
        hash.update(target.repository.as_str());
        hash.update(b"/");
        hash.update(target.arch.as_str());
        hash.update(b"\0\0");
        if let Some(code) = target.code.as_ref().or(target.state.as_ref()) {
            hash.update(code.as_str());
        }
        hash.update(b"\0\0");
        for entry in &target.entries {
            if let ResultEntry::Status(status) = entry {
                if let Some(package) = &status.package {
                    hash.update(package.as_str());
                }
                hash.update(b"\0");
                if let Some(code) = &status.code {
                    hash.update(code.as_str());
                }
                hash.update(b"\0");
            }
        }
    }
    // bs_srcserver returns zeros rather than the MD5 of an empty stream.
    let digest = if results.is_empty() {
        0
    } else {
        u128::from_be_bytes(hash.finalize().into())
    };
    format!("{digest:032x}")
        .try_into()
        .expect("formatted MD5 is 32 lowercase hexadecimal digits")
}

struct Rendered {
    state: Md5,
    body: String,
}

impl Rendered {
    fn new(mut list: ResultList, state: Md5) -> Result<Self, ApiError> {
        list.state = Some(state);
        let body = xml::to_string(&list).map_err(ApiError::internal)?;
        let state = list.state.expect("cursor set before serialization");
        Ok(Self { state, body })
    }

    fn into_response(self) -> Response {
        ([(CONTENT_TYPE, BACKEND_XML_CONTENT_TYPE)], self.body).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cursor(result: &str) -> Md5 {
        let list: ResultList =
            xml::from_str(&format!("<resultlist>{result}</resultlist>")).expect("valid result XML");
        result_state(&list.results)
    }

    const RESULT: &str = r#"<result project="Core" repository="standard" arch="x86_64" code="building"><status package="pkg" code="failed"/></result>"#;

    #[test]
    fn empty_selection_uses_zero_cursor() {
        assert_eq!(
            result_state(&[]).as_str(),
            "00000000000000000000000000000000"
        );
    }

    #[test]
    fn cursor_ignores_presentation_and_accepts_legacy_state() {
        let expected = cursor(RESULT);
        assert_eq!(expected, cursor(&RESULT.replacen("code=", "state=", 1)));
        assert_eq!(
            expected,
            cursor(
                r#"<result project="Core" repository="standard" arch="x86_64" code="building" dirty="true" details="pending">
                    <status package="pkg" code="failed" versrel="1-2"><details>error</details></status>
                    <binarylist package="pkg"/><summary><statuscount code="failed" count="1"/></summary>
                </result>"#
            )
        );
    }

    #[test]
    fn cursor_tracks_target_and_package_states() {
        let expected = cursor(RESULT);
        for (from, to) in [
            ("Core", "Other"),
            ("standard", "backup"),
            ("x86_64", "aarch64"),
            ("building", "unpublished"),
            ("failed", "succeeded"),
            ("pkg", "other"),
            (r#"<status package="pkg" code="failed"/>"#, ""),
        ] {
            assert_ne!(expected, cursor(&RESULT.replace(from, to)), "{from}");
        }
    }
}
