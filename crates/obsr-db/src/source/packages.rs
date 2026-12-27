//! Package identity, metadata, and soft deletion within projects.

use std::future::Future;

use futures_util::TryStreamExt;
use obsr_model::scm::ScmUrl;
use obsr_model::types::{NameError, PackageName, ProjectName};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::Visibility;
use super::meta::{self, MetaError, PackageMetaChildren};
use super::projects::PageLimit;
use super::references::{self, DevelReferrer, PackageRef};
use super::scm::{self, queue::ScmError};
use crate::error::constraint;

/// A stored package; an ID never changes or identifies a recreated package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Stable row identity.
    pub id: i64,
    /// Owning project.
    pub project_id: i64,
    /// Case-sensitive name within its project.
    pub name: PackageName,
    /// Deletion time, if this incarnation is archived.
    pub deleted_at: Option<OffsetDateTime>,
}

struct PackageRow {
    id: i64,
    project_id: i64,
    name: String,
    deleted_at: Option<OffsetDateTime>,
}

impl TryFrom<PackageRow> for Package {
    type Error = NameError;

    fn try_from(row: PackageRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            project_id: row.project_id,
            name: row.name.try_into()?,
            deleted_at: row.deleted_at,
        })
    }
}

/// The name and display title of a live package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSummary {
    /// Case-sensitive name within its project.
    pub name: PackageName,
    /// Display title, which may be empty.
    pub title: String,
}

/// Filters and bounds for a page of live package summaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageSummaryQuery<'a> {
    /// Case-insensitive literal substring of the name or title. Blank means no filter.
    pub q: Option<&'a str>,
    /// Maximum number of summaries to return.
    pub limit: PageLimit,
    /// Number of matching packages to skip; must be nonnegative.
    pub offset: i64,
}

/// Live package summaries and counts from the same database snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSummaryPage {
    /// The requested page, ordered by name and then by ID.
    pub items: Vec<PackageSummary>,
    /// Number of live packages matching the filter, before pagination.
    pub total: i64,
    /// Number of live packages in the project, before filtering or pagination.
    pub project_total: i64,
}

/// A page of live package names in bytewise order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageNamePage {
    /// Live names within the requested project.
    pub items: Vec<PackageName>,
    /// Last returned name if another name exists, otherwise `None`.
    pub next_after: Option<PackageName>,
}

/// Named external reference to the package used for development.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevelopmentPackage {
    /// Project name.
    pub project: ProjectName,
    /// Package name in that project.
    pub package: PackageName,
}

/// The mutable fields stored on the package row.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackageFields {
    /// Display title.
    pub title: String,
    /// Display description.
    pub description: String,
    /// Optional package homepage.
    pub url: Option<String>,
    /// Optional name used for releases.
    pub releasename: Option<String>,
    /// Optional build counter synchronization tag.
    pub bcntsynctag: Option<String>,
    /// Named development package.
    pub devel_package: Option<DevelopmentPackage>,
}

/// Replaceable package metadata.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackageMetaSpec {
    /// Fields on the package row.
    pub fields: PackageFields,
    /// Flags and role assignments.
    pub children: PackageMetaChildren,
    /// Direct package Git source; does not include the project-wide registration.
    pub scmsync: Option<ScmUrl>,
}

/// Errors from package storage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PackageError {
    /// The live name is already taken within the project.
    #[error("package name already exists")]
    PackageExists,
    /// The requested state of the package or its live project was not found.
    #[error("package or live owning project not found")]
    NotFound,
    /// Reverse-reference operations require a fresh snapshot after locking.
    #[error("package reference checks and detach require a read committed transaction")]
    RequiresReadCommitted,
    /// The named development target could not be resolved.
    #[error("development package {project}/{package} not found")]
    UnknownDevelopmentPackage {
        /// Target project.
        project: ProjectName,
        /// Target package.
        package: PackageName,
    },
    /// `_project` is represented by project configuration, not a package row.
    #[error("_project is reserved for project configuration")]
    ReservedProjectPackage,
    /// An update attempted to rename or move a package.
    #[error("package name and project are immutable")]
    Immutable,
    /// A row contained an invalid domain name.
    #[error(transparent)]
    Name(#[from] NameError),
    /// Replacing or reading the normalized metadata failed.
    #[error(transparent)]
    Meta(#[from] MetaError),
    /// Replacing the package's direct Git source failed.
    #[error(transparent)]
    Scm(#[from] ScmError),
    /// A row contained invalid metadata.
    #[error("invalid stored package metadata")]
    InvalidMetadata,
    /// The requested page offset was negative.
    #[error("package summary page offset must be nonnegative")]
    InvalidOffset,
    /// Other database errors.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for PackageError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("packages_live_name_key") => Self::PackageExists,
            Some("packages_name_ck") => Self::ReservedProjectPackage,
            Some("packages_immutable") => Self::Immutable,
            _ => Self::Database(error),
        }
    }
}

/// Package storage in a caller-owned transaction.
///
/// Roll back the transaction if a write fails. Use a repeatable-read transaction
/// when metadata loaded in multiple statements must reflect a single snapshot.
pub trait PackageRepository: Sync {
    /// Creates a package in a live project.
    fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        name: &PackageName,
    ) -> impl Future<Output = Result<Package, PackageError>> + Send;

    /// Looks up the current live incarnation by project and package name.
    fn get_by_name(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        name: &PackageName,
    ) -> impl Future<Output = Result<Option<Package>, PackageError>> + Send;

    /// Lists packages by name and then by ID within the project.
    fn list(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        visibility: Visibility,
    ) -> impl Future<Output = Result<Vec<Package>, PackageError>> + Send;

    /// Lists one page of live package names in a live project, in bytewise order.
    ///
    /// Reads at most `limit + 1` rows. The cursor is an exclusive lower bound,
    /// even if the cursor name no longer exists. Missing or archived projects
    /// return an empty page. The caller is responsible for checking project access.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or a returned package name is invalid.
    fn list_live_names_page(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        after: Option<&PackageName>,
        limit: PageLimit,
    ) -> impl Future<Output = Result<PackageNamePage, PackageError>> + Send;

    /// Lists live packages by name and then by ID within a live project.
    ///
    /// Returns an empty list if the project does not exist or is archived.
    /// The caller is responsible for checking access to the project.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or a stored package name is invalid.
    fn list_summaries(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> impl Future<Output = Result<Vec<PackageSummary>, PackageError>> + Send;

    /// Lists a page of live package summaries within a live project.
    ///
    /// The caller must check access to the project. Missing and archived
    /// projects return an empty page with zero counts. An out-of-range page
    /// returns no items but retains both counts.
    ///
    /// # Errors
    ///
    /// Returns [`PackageError::InvalidOffset`] for a negative offset, or an
    /// error if the query fails or a returned package name is invalid.
    fn list_summaries_page(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        query: PackageSummaryQuery<'_>,
    ) -> impl Future<Output = Result<PackageSummaryPage, PackageError>> + Send;

    /// Locks a live package for writes, after locking its project against deletion.
    fn lock(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<Package, PackageError>> + Send;

    /// Replaces package metadata atomically with the caller's transaction.
    ///
    /// When updating `_meta`, also append its XML snapshot with
    /// [`super::meta_revisions::MetaRevisionRepository::commit`] in the same transaction.
    /// A spec with a Git source requires a READ COMMITTED transaction. A spec
    /// without a Git source removes only the direct package registration.
    fn replace_meta(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        spec: &PackageMetaSpec,
    ) -> impl Future<Output = Result<(), PackageError>> + Send;

    /// Loads the metadata of a live package.
    fn load_meta(
        &self,
        conn: &mut PgConnection,
        id: i64,
    ) -> impl Future<Output = Result<PackageMetaSpec, PackageError>> + Send;

    /// Locks a live package and lists its live development referrers, excluding itself.
    ///
    /// Waits for concurrent restores of referring packages and their projects
    /// before reading live references. Keep the locks through the deletion
    /// decision, detach and archive by using the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`PackageError::RequiresReadCommitted`] outside READ COMMITTED,
    /// [`PackageError::NotFound`] if the package or project is not live, or a query error.
    /// Concurrent deletes can deadlock; retry the whole transaction on SQLSTATE `40P01`.
    fn devel_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<Vec<DevelReferrer>, PackageError>> + Send;

    /// Clears incoming development references other than the package's own and reports live changes.
    ///
    /// Locks the live target until the transaction ends. Does not apply deletion policy.
    ///
    /// # Errors
    ///
    /// Returns [`PackageError::RequiresReadCommitted`] outside READ COMMITTED,
    /// [`PackageError::NotFound`] if the package or project is not live, or a write error.
    /// Concurrent deletes can deadlock; retry the whole transaction on SQLSTATE `40P01`.
    fn detach_devel_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<Vec<PackageRef>, PackageError>> + Send;

    /// Archives a package without discarding its source history.
    ///
    /// Does not check or detach development references.
    fn soft_delete(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<(), PackageError>> + Send;

    /// Restores an archived package in a live project.
    fn undelete(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> impl Future<Output = Result<(), PackageError>> + Send;
}

/// Stateless PostgreSQL package repository.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgPackages;

impl PackageRepository for PgPackages {
    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
        name: &PackageName,
    ) -> Result<Package, PackageError> {
        sqlx::query_scalar!(
            "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR SHARE",
            project_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(PackageError::NotFound)?;
        let id = sqlx::query_scalar!(
            "INSERT INTO packages (project_id, name) VALUES ($1, $2) RETURNING id",
            project_id,
            name.as_str(),
        )
        .fetch_one(&mut **tx)
        .await?;
        Ok(Package {
            id,
            project_id,
            name: name.clone(),
            deleted_at: None,
        })
    }

    async fn get_by_name(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        name: &PackageName,
    ) -> Result<Option<Package>, PackageError> {
        Ok(sqlx::query_as!(
            PackageRow,
            "SELECT p.id, p.project_id, p.name, p.deleted_at FROM packages p
             JOIN projects j ON j.id = p.project_id WHERE p.project_id = $1 AND p.name = $2
               AND p.deleted_at IS NULL AND j.deleted_at IS NULL",
            project_id,
            name.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .map(Package::try_from)
        .transpose()?)
    }

    async fn list(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        visibility: Visibility,
    ) -> Result<Vec<Package>, PackageError> {
        sqlx::query_as!(
            PackageRow,
            "SELECT p.id, p.project_id, p.name, p.deleted_at FROM packages p
             JOIN projects j ON j.id = p.project_id WHERE p.project_id = $1
               AND ($2 OR (p.deleted_at IS NULL AND j.deleted_at IS NULL)) ORDER BY p.name, p.id",
            project_id,
            visibility == Visibility::IncludeDeleted,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| Ok(row.try_into()?))
        .collect()
    }

    async fn list_live_names_page(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        after: Option<&PackageName>,
        limit: PageLimit,
    ) -> Result<PackageNamePage, PackageError> {
        let limit = limit.get();
        let mut rows = sqlx::query!(
            "SELECT p.name FROM packages p
             JOIN projects j ON j.id = p.project_id
             WHERE p.project_id = $1 AND p.deleted_at IS NULL AND j.deleted_at IS NULL
               AND ($2::text IS NULL OR p.name > $2)
             ORDER BY p.name LIMIT $3",
            project_id,
            after.map(PackageName::as_str),
            i64::from(limit) + 1,
        )
        .fetch_all(conn)
        .await?;

        let has_more = rows.len() > usize::from(limit);
        rows.truncate(usize::from(limit));
        let items = rows
            .into_iter()
            .map(|row| row.name.try_into())
            .collect::<Result<Vec<_>, NameError>>()?;
        let next_after = if has_more {
            items.last().cloned()
        } else {
            None
        };
        Ok(PackageNamePage { items, next_after })
    }

    async fn list_summaries(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> Result<Vec<PackageSummary>, PackageError> {
        sqlx::query!(
            "SELECT p.name, p.title FROM packages p
             JOIN projects j ON j.id = p.project_id
             WHERE p.project_id = $1 AND p.deleted_at IS NULL AND j.deleted_at IS NULL
             ORDER BY p.name, p.id",
            project_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| {
            Ok(PackageSummary {
                name: row.name.try_into()?,
                title: row.title,
            })
        })
        .collect()
    }

    async fn list_summaries_page(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        query: PackageSummaryQuery<'_>,
    ) -> Result<PackageSummaryPage, PackageError> {
        if query.offset < 0 {
            return Err(PackageError::InvalidOffset);
        }
        let search = query.q.map(str::trim).filter(|q| !q.is_empty());
        let mut rows = sqlx::query!(
            r#"WITH candidates AS (
                   SELECT p.id, p.name, p.title,
                          ($2::text IS NULL
                           OR strpos(lower(p.name), lower($2 COLLATE "C")) > 0
                           OR strpos(lower(p.title COLLATE "und-x-icu"),
                                     lower($2 COLLATE "und-x-icu")) > 0) AS matched
                   FROM packages p
                   JOIN projects j ON j.id = p.project_id
                   WHERE p.project_id = $1 AND p.deleted_at IS NULL AND j.deleted_at IS NULL
               ), counts AS (
                   SELECT count(*) FILTER (WHERE matched) AS total, count(*) AS project_total
                   FROM candidates
               ), page AS (
                   SELECT id, name, title FROM candidates WHERE matched
                   ORDER BY name, id LIMIT $3 OFFSET $4
               )
               SELECT counts.total AS "total!", counts.project_total AS "project_total!",
                      page.name AS "name?", page.title AS "title?"
               FROM counts LEFT JOIN page ON true
               ORDER BY page.name, page.id"#,
            project_id,
            search,
            i64::from(query.limit.get()),
            query.offset,
        )
        .fetch(conn);

        // The aggregate supplies one row even when the page has no items.
        let mut row = rows.try_next().await?.ok_or(sqlx::Error::RowNotFound)?;
        let mut page = PackageSummaryPage {
            items: Vec::new(),
            total: row.total,
            project_total: row.project_total,
        };
        while let Some((name, title)) = row.name.zip(row.title) {
            page.items.push(PackageSummary {
                name: name.try_into()?,
                title,
            });
            let Some(next) = rows.try_next().await? else {
                break;
            };
            row = next;
        }
        Ok(page)
    }

    async fn lock(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<Package, PackageError> {
        lock_parent(tx, id).await?;
        Ok(sqlx::query_as!(
            PackageRow,
            "SELECT id, project_id, name, deleted_at FROM packages
             WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
            id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(PackageError::NotFound)?
        .try_into()?)
    }

    async fn replace_meta(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
        spec: &PackageMetaSpec,
    ) -> Result<(), PackageError> {
        // Lock the target before the owner so detach can update the owner while
        // a competing replacement waits to resolve the development package.
        let fields = &spec.fields;
        let target = match &fields.devel_package {
            Some(target) => Some(
                sqlx::query_scalar!(
                    "SELECT p.id FROM packages p JOIN projects j ON j.id = p.project_id
                     WHERE j.name = $1 AND p.name = $2 AND p.deleted_at IS NULL AND j.deleted_at IS NULL
                     FOR KEY SHARE OF p, j",
                    target.project.as_str(),
                    target.package.as_str(),
                )
                .fetch_optional(&mut **tx)
                .await?
                .ok_or_else(|| PackageError::UnknownDevelopmentPackage {
                    project: target.project.clone(),
                    package: target.package.clone(),
                })?,
            ),
            None => None,
        };
        let package = self.lock(tx, id).await?;
        if let Some(url) = &spec.scmsync {
            scm::set_source(tx, package.project_id, Some(id), url).await?;
        } else {
            scm::remove_source(tx, package.project_id, Some(id)).await?;
        }
        meta::replace_package_children(tx, package.project_id, id, &spec.children).await?;
        sqlx::query!(
            "UPDATE packages SET title = $2, description = $3, url = $4, releasename = $5,
                                 bcntsynctag = $6, devel_package_id = $7, updated_at = now()
             WHERE id = $1",
            id,
            fields.title,
            fields.description,
            fields.url.as_deref(),
            fields.releasename.as_deref(),
            fields.bcntsynctag.as_deref(),
            target,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn load_meta(
        &self,
        conn: &mut PgConnection,
        id: i64,
    ) -> Result<PackageMetaSpec, PackageError> {
        let row = sqlx::query!(
            r#"SELECT p.project_id, p.title, p.description, p.url, p.releasename, p.bcntsynctag,
                      dj.name AS "devel_project?", d.name AS "devel_package?", s.url AS "scmsync?"
               FROM packages p JOIN projects j ON p.project_id = j.id
               LEFT JOIN packages d ON p.devel_package_id = d.id
               LEFT JOIN projects dj ON d.project_id = dj.id
               LEFT JOIN scm_sources s ON s.project_id = p.project_id AND s.package_id = p.id
               WHERE p.id = $1 AND p.deleted_at IS NULL AND j.deleted_at IS NULL"#,
            id,
        )
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(PackageError::NotFound)?;
        let devel_package = decode_devel(row.devel_project, row.devel_package)?;
        let scmsync = decode_scmsync(row.scmsync.as_deref())?;
        let children = meta::load_package_children(conn, row.project_id, id).await?;
        Ok(PackageMetaSpec {
            fields: PackageFields {
                title: row.title,
                description: row.description,
                url: row.url,
                releasename: row.releasename,
                bcntsynctag: row.bcntsynctag,
                devel_package,
            },
            children,
            scmsync,
        })
    }

    async fn devel_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> Result<Vec<DevelReferrer>, PackageError> {
        references::devel_referrers(tx, id).await
    }

    async fn detach_devel_referrers(
        &self,
        tx: &mut PgTransaction<'_>,
        id: i64,
    ) -> Result<Vec<PackageRef>, PackageError> {
        references::detach_devel_referrers(tx, id).await
    }

    async fn soft_delete(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<(), PackageError> {
        references::lock_package_target(tx, id).await?;
        sqlx::query!(
            "UPDATE packages SET deleted_at = now(), updated_at = now() WHERE id = $1",
            id
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn undelete(&self, tx: &mut PgTransaction<'_>, id: i64) -> Result<(), PackageError> {
        lock_parent(tx, id).await?;
        let result = sqlx::query!(
            "UPDATE packages SET deleted_at = NULL, deleted_with_project = false, updated_at = now()
             WHERE id = $1 AND deleted_at IS NOT NULL",
            id,
        )
        .execute(&mut **tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(PackageError::NotFound);
        }
        Ok(())
    }
}

pub(super) fn decode_devel(
    project: Option<String>,
    package: Option<String>,
) -> Result<Option<DevelopmentPackage>, NameError> {
    project
        .zip(package)
        .map(|(project, package)| {
            Ok(DevelopmentPackage {
                project: project.try_into()?,
                package: package.try_into()?,
            })
        })
        .transpose()
}

pub(super) fn decode_scmsync(url: Option<&str>) -> Result<Option<ScmUrl>, PackageError> {
    url.map(ScmUrl::parse)
        .transpose()
        .map_err(|_| PackageError::InvalidMetadata)
}

pub(super) async fn lock_parent(
    tx: &mut PgTransaction<'_>,
    package_id: i64,
) -> Result<(), PackageError> {
    sqlx::query_scalar!(
        "SELECT j.id FROM projects j JOIN packages p ON p.project_id = j.id
         WHERE p.id = $1 AND j.deleted_at IS NULL FOR SHARE OF j",
        package_id,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(PackageError::NotFound)?;
    Ok(())
}
