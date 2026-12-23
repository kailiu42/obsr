//! Batch reads of package metadata and HEADs for project-wide synchronization.

use obsr_model::types::{FlagKind, FlagState, Md5, PackageName, Rev, SrcMd5};
use sqlx::PgConnection;

use crate::source::meta;
use crate::source::packages::{self, PackageError, PackageFields, PackageMetaSpec};

/// Live packages and their non-shadowed archived counterparts.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProjectPackages {
    /// Live packages in name order.
    pub live: Vec<ProjectPackage>,
    /// Latest archived package per name, excluding live names, in name order.
    pub archived: Vec<ProjectPackage>,
}

/// A package incarnation projected for synchronization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPackage {
    /// Stable package identity.
    pub id: i64,
    /// Name within the project.
    pub name: PackageName,
    /// Metadata, including only the package's direct source registration.
    pub meta: PackageMetaSpec,
    /// Whether the package has a `lock` enable rule, independent of the project lock.
    pub locked: bool,
    /// Latest committed revision, if any.
    pub head: Option<PackageHead>,
}

/// The latest committed source revision and its single-file link identity, if applicable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageHead {
    /// Revision number.
    pub rev: Rev,
    /// Unexpanded source tree digest.
    pub srcmd5: SrcMd5,
    /// Commit message.
    pub comment: Option<String>,
    /// Digest of `_link` when it is the only entry in this tree.
    pub link_md5: Option<Md5>,
}

/// Loads a live project's package projection in four statements.
///
/// The caller must hold the project row lock (`FOR NO KEY UPDATE` or stronger)
/// or use a REPEATABLE READ transaction for a consistent snapshot across queries.
/// An absent or archived project has an empty projection.
///
/// # Errors
///
/// Returns an error if PostgreSQL cannot read the projection or its data is invalid.
pub async fn load(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<ProjectPackages, PackageError> {
    let rows = sqlx::query!(
        r#"SELECT p.id AS "id!", p.name AS "name!", p.deleted_at IS NOT NULL AS "archived!",
                  p.title AS "title!", p.description AS "description!", p.url, p.releasename,
                  p.bcntsynctag, dj.name AS "devel_project?", d.name AS "devel_package?",
                  s.url AS "scmsync?", head.rev AS "rev?", head.srcmd5 AS "srcmd5?", head.comment,
                  link.md5 AS "link_md5?"
           FROM (
               SELECT DISTINCT ON (p.name) p.*
               FROM packages p JOIN projects j ON j.id = p.project_id
               WHERE p.project_id = $1 AND j.deleted_at IS NULL
               ORDER BY p.name, p.deleted_at DESC NULLS FIRST, p.id DESC
           ) p
           LEFT JOIN packages d ON p.devel_package_id = d.id
           LEFT JOIN projects dj ON d.project_id = dj.id
           LEFT JOIN scm_sources s ON s.project_id = p.project_id AND s.package_id = p.id
           LEFT JOIN LATERAL (
               SELECT rev, srcmd5, comment FROM source_revisions
               WHERE package_id = p.id ORDER BY rev DESC LIMIT 1
           ) head ON true
           LEFT JOIN source_tree_entries link
               ON link.package_id = p.id AND link.srcmd5 = head.srcmd5 AND link.name = '_link'
              AND NOT EXISTS (
                  SELECT 1 FROM source_tree_entries other
                  WHERE other.package_id = link.package_id AND other.srcmd5 = link.srcmd5
                    AND other.name <> '_link'
              )
           ORDER BY p.name"#,
        project_id,
    )
    .fetch_all(&mut *conn)
    .await?;
    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    let mut children = meta::load_package_children_batch(conn, project_id, &ids).await?;
    let mut result = ProjectPackages::default();
    for row in rows {
        let children = children.remove(&row.id).unwrap_or_default();
        let locked = children
            .flags
            .iter()
            .any(|flag| flag.kind == FlagKind::Lock && flag.state == FlagState::Enable);
        let head = match (row.rev, row.srcmd5) {
            (Some(rev), Some(srcmd5)) => Some(PackageHead {
                rev: Rev::new(u64::try_from(rev).map_err(|_| PackageError::InvalidMetadata)?),
                srcmd5: srcmd5.try_into()?,
                comment: row.comment,
                link_md5: row.link_md5.map(Md5::try_from).transpose()?,
            }),
            (None, None) => None,
            _ => return Err(PackageError::InvalidMetadata),
        };
        let package = ProjectPackage {
            id: row.id,
            name: row.name.try_into()?,
            meta: PackageMetaSpec {
                fields: PackageFields {
                    title: row.title,
                    description: row.description,
                    url: row.url,
                    releasename: row.releasename,
                    bcntsynctag: row.bcntsynctag,
                    devel_package: packages::decode_devel(row.devel_project, row.devel_package)?,
                },
                children,
                scmsync: packages::decode_scmsync(row.scmsync.as_deref())?,
            },
            locked,
            head,
        };
        if row.archived {
            result.archived.push(package);
        } else {
            result.live.push(package);
        }
    }
    Ok(result)
}
