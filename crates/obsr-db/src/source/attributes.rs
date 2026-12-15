//! Explicit source attributes. Callers authorize and validate definitions and
//! values in the same transaction as the write. Inheritance and defaults are
//! presentation choices and never enter the stored metadata tree.

mod catalog;

use std::collections::HashSet;

use obsr_model::types::Login;
use obsr_model::xml::{
    self,
    attribute::{Attribute, Attributes, Issue},
};
use sqlx::{Acquire, PgTransaction};

use super::Visibility;
use super::meta_revisions::{
    MetaFileName, MetaOwner, MetaRevisionError, MetaTree, NewMetaRevision, PgMetaRevisions,
    lock_owner,
};

/// An exact container. A binary belongs to a package, not directly to a project.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scope {
    /// Owning project identity, even for a package.
    pub project_id: i64,
    /// Absent for a project attribute.
    pub package_id: Option<i64>,
    /// Absent for a project or package attribute.
    pub binary: Option<String>,
}

impl Scope {
    fn owner(&self) -> MetaOwner {
        self.package_id
            .map_or(MetaOwner::Project(self.project_id), MetaOwner::Package)
    }
}

/// A reverse lookup result, before any caller-specific visibility filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedAttribute {
    /// Exact scope of the explicit instance.
    pub scope: Scope,
    /// Stored values and issues in their original order.
    pub attribute: Attribute,
}

/// Attribute catalog or instance operation failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttributeError {
    /// Missing catalog entry, principal or owner.
    #[error("attribute reference not found")]
    NotFound,
    /// The input or a stored field violates the model contract.
    #[error("invalid attribute: {0}")]
    Invalid(&'static str),
    /// An instance could not be rendered for the metadata tree.
    #[error(transparent)]
    Xml(#[from] xml::XmlError),
    /// The owner lock or history operation failed.
    #[error(transparent)]
    History(#[from] MetaRevisionError),
    /// A database operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// PostgreSQL attribute catalog and instance repository.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgAttributes;

struct Instance {
    project_id: i64,
    package_id: Option<i64>,
    binary: Option<String>,
    namespace: String,
    name: String,
    vals: Vec<String>,
    issue_names: Vec<String>,
    trackers: Vec<String>,
}

impl From<Instance> for Attribute {
    fn from(row: Instance) -> Self {
        Self {
            namespace: row.namespace,
            name: row.name,
            binary: row.binary,
            values: row.vals,
            issues: row
                .issue_names
                .into_iter()
                .zip(row.trackers)
                .map(|(name, tracker)| Issue { name, tracker })
                .collect(),
        }
    }
}

async fn snapshot(
    tx: &mut PgTransaction<'_>,
    project_id: i64,
    package_id: Option<i64>,
    user: &Login,
) -> Result<MetaTree, AttributeError> {
    let scope = Scope {
        project_id,
        package_id,
        binary: None,
    };
    // Catalog cascades also change archived owners. Read their remaining
    // instances directly, including binaries, before they can be restored.
    let attributes = sqlx::query_as!(Instance,
        r#"SELECT i.project_id, i.package_id, i."binary", n.name AS namespace, t.name,
                  ARRAY(SELECT value FROM attribute_values WHERE instance_id = i.id ORDER BY position) AS "vals!",
                  ARRAY(SELECT name FROM attribute_issues WHERE instance_id = i.id ORDER BY position) AS "issue_names!",
                  ARRAY(SELECT tracker FROM attribute_issues WHERE instance_id = i.id ORDER BY position) AS "trackers!"
           FROM attribute_instances i
           JOIN attribute_types t ON t.id = i.type_id
           JOIN attribute_namespaces n ON n.id = t.namespace_id
           WHERE i.project_id = $1 AND i.package_id IS NOT DISTINCT FROM $2
           ORDER BY i."binary" NULLS FIRST, n.name, t.name"#,
        project_id, package_id)
        .fetch_all(&mut **tx).await?.into_iter().map(Attribute::from).collect();
    let content = xml::to_string(&Attributes { attributes })?;
    Ok(PgMetaRevisions
        .replace_locked_file(
            tx,
            scope.owner(),
            project_id,
            MetaFileName::Attribute,
            NewMetaRevision {
                meta: content.as_bytes(),
                user_login: user,
                comment: None,
                request_id: None,
            },
        )
        .await?)
}

fn batch_keys(batch: &Attributes) -> Result<(Vec<&str>, Vec<&str>), AttributeError> {
    if batch.attributes.is_empty() {
        return Err(AttributeError::Invalid("empty batch"));
    }
    let mut targets = HashSet::with_capacity(batch.attributes.len());
    let mut namespaces = Vec::with_capacity(batch.attributes.len());
    let mut names = Vec::with_capacity(batch.attributes.len());
    for item in &batch.attributes {
        if !targets.insert((&item.namespace, &item.name, &item.binary)) {
            return Err(AttributeError::Invalid("duplicate instance"));
        }
        namespaces.push(item.namespace.as_str());
        names.push(item.name.as_str());
    }
    Ok((namespaces, names))
}

impl PgAttributes {
    /// Lists only explicit instances in this exact live scope.
    ///
    /// # Errors
    /// Returns database failures.
    pub async fn list(
        &self,
        tx: &mut PgTransaction<'_>,
        scope: &Scope,
    ) -> Result<Attributes, AttributeError> {
        let attributes = sqlx::query_as!(Instance,
            r#"SELECT project_id AS "project_id!", package_id, "binary", namespace AS "namespace!", name AS "name!",
                      vals AS "vals!", issue_names AS "issue_names!", trackers AS "trackers!"
               FROM live_attribute_instances
               WHERE project_id = $1 AND package_id IS NOT DISTINCT FROM $2 AND "binary" IS NOT DISTINCT FROM $3
               ORDER BY namespace, name"#,
            scope.project_id, scope.package_id, scope.binary.as_deref())
            .fetch_all(&mut **tx).await?.into_iter().map(Attribute::from).collect();
        Ok(Attributes { attributes })
    }

    /// Finds all live containers carrying a qualified type, including empty instances.
    ///
    /// # Errors
    /// Returns database failures.
    pub async fn by_type(
        &self,
        tx: &mut PgTransaction<'_>,
        namespace: &str,
        name: &str,
    ) -> Result<Vec<LocatedAttribute>, AttributeError> {
        Ok(sqlx::query_as!(Instance,
            r#"SELECT project_id AS "project_id!", package_id, "binary", namespace AS "namespace!", name AS "name!",
                      vals AS "vals!", issue_names AS "issue_names!", trackers AS "trackers!"
               FROM live_attribute_instances WHERE namespace = $1 AND name = $2
               ORDER BY project_id, package_id NULLS FIRST, "binary" NULLS FIRST"#, namespace, name)
            .fetch_all(&mut **tx).await?.into_iter().map(|row| LocatedAttribute {
                scope: Scope { project_id: row.project_id, package_id: row.package_id, binary: row.binary.clone() },
                attribute: row.into(),
            }).collect())
    }

    /// Replaces only the named instances, with one complete owner snapshot.
    /// Each package entry can name its own binary. The caller owns the outer
    /// transaction; a failed batch rolls back to a savepoint.
    ///
    /// # Errors
    /// Rejects missing references, duplicate targets, invalid scopes and storage failures.
    pub async fn replace(
        &self,
        tx: &mut PgTransaction<'_>,
        owner: MetaOwner,
        batch: &Attributes,
        user: &Login,
    ) -> Result<MetaTree, AttributeError> {
        let (namespaces, names) = batch_keys(batch)?;
        let mut write = tx.begin().await?;
        let ids = lock_types(&mut write, &namespaces, &names).await?;
        if ids.len() != batch.attributes.len() {
            return Err(AttributeError::NotFound);
        }
        let project_id = lock_owner(&mut write, owner, Visibility::Live).await?;
        let package_id = match owner {
            MetaOwner::Project(_) => None,
            MetaOwner::Package(id) => Some(id),
        };
        for (item, type_id) in batch.attributes.iter().zip(ids) {
            remove(
                &mut write,
                project_id,
                package_id,
                item.binary.as_deref(),
                type_id,
            )
            .await?;
            insert(&mut write, project_id, package_id, item, type_id).await?;
        }
        let tree = snapshot(&mut write, project_id, package_id, user).await?;
        write.commit().await?;
        Ok(tree)
    }

    /// Deletes one exact instance. Missing instances do not create revisions.
    ///
    /// # Errors
    /// Rejects an invalid owner or a database or snapshot failure.
    pub async fn delete(
        &self,
        tx: &mut PgTransaction<'_>,
        scope: &Scope,
        namespace: &str,
        name: &str,
        user: &Login,
    ) -> Result<bool, AttributeError> {
        let mut write = tx.begin().await?;
        let Some(type_id) = lock_types(&mut write, &[namespace], &[name]).await?.pop() else {
            return Ok(false);
        };
        if lock_owner(&mut write, scope.owner(), Visibility::Live).await? != scope.project_id {
            return Err(AttributeError::NotFound);
        }
        let changed = remove(
            &mut write,
            scope.project_id,
            scope.package_id,
            scope.binary.as_deref(),
            type_id,
        )
        .await?;
        if changed {
            snapshot(&mut write, scope.project_id, scope.package_id, user).await?;
        }
        write.commit().await?;
        Ok(changed)
    }

    /// Removes a definition and its instances, snapshotting even archived owners.
    ///
    /// # Errors
    /// Returns database or snapshot failures.
    pub async fn delete_definition(
        &self,
        tx: &mut PgTransaction<'_>,
        namespace: &str,
        name: &str,
        user: &Login,
    ) -> Result<bool, AttributeError> {
        delete_catalog(tx, namespace, Some(name), user).await
    }

    /// Removes a namespace, all its definitions and their instances atomically.
    ///
    /// # Errors
    /// Returns database or snapshot failures.
    pub async fn delete_namespace(
        &self,
        tx: &mut PgTransaction<'_>,
        namespace: &str,
        user: &Login,
    ) -> Result<bool, AttributeError> {
        delete_catalog(tx, namespace, None, user).await
    }
}

// Lock catalog roots first. Re-read their types after waiting for concurrent
// definition changes, returning IDs in request order rather than lock order.
async fn lock_types(
    tx: &mut PgTransaction<'_>,
    namespaces: &[&str],
    names: &[&str],
) -> Result<Vec<i64>, AttributeError> {
    let roots = sqlx::query_scalar!(
        "SELECT id FROM attribute_namespaces WHERE name = ANY($1) ORDER BY id FOR SHARE",
        namespaces as _
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar!(
        r#"WITH locked AS (
            SELECT t.id, q.ord FROM unnest($1::text[], $2::text[]) WITH ORDINALITY q(ns, name, ord)
            JOIN attribute_namespaces n ON n.name = q.ns
            JOIN attribute_types t ON t.namespace_id = n.id AND t.name = q.name
            WHERE n.id = ANY($3) ORDER BY t.id FOR SHARE OF t
        ) SELECT id AS "id!" FROM locked ORDER BY ord"#,
        namespaces as _,
        names as _,
        &roots[..]
    )
    .fetch_all(&mut **tx)
    .await?)
}

async fn remove(
    tx: &mut PgTransaction<'_>,
    project: i64,
    package: Option<i64>,
    binary: Option<&str>,
    type_id: i64,
) -> Result<bool, AttributeError> {
    Ok(sqlx::query!("DELETE FROM attribute_instances WHERE project_id = $1
        AND package_id IS NOT DISTINCT FROM $2 AND \"binary\" IS NOT DISTINCT FROM $3 AND type_id = $4",
        project, package, binary, type_id).execute(&mut **tx).await?.rows_affected() != 0)
}

async fn insert(
    tx: &mut PgTransaction<'_>,
    project: i64,
    package: Option<i64>,
    item: &Attribute,
    type_id: i64,
) -> Result<(), AttributeError> {
    let id = sqlx::query_scalar!(
        "INSERT INTO attribute_instances(project_id, package_id, \"binary\", type_id)
        VALUES ($1, $2, $3, $4) RETURNING id",
        project,
        package,
        item.binary.as_deref(),
        type_id
    )
    .fetch_one(&mut **tx)
    .await?;
    if !item.values.is_empty() {
        sqlx::query!(
            "INSERT INTO attribute_values(instance_id, position, value)
            SELECT $1, ord - 1, value FROM unnest($2::text[]) WITH ORDINALITY v(value, ord)",
            id,
            &item.values[..]
        )
        .execute(&mut **tx)
        .await?;
    }
    if !item.issues.is_empty() {
        let (names, trackers): (Vec<_>, Vec<_>) = item
            .issues
            .iter()
            .map(|issue| (issue.name.as_str(), issue.tracker.as_str()))
            .unzip();
        sqlx::query!("INSERT INTO attribute_issues(instance_id, position, name, tracker)
            SELECT $1, ord - 1, name, tracker FROM unnest($2::text[], $3::text[]) WITH ORDINALITY v(name, tracker, ord)",
            id, &names[..] as _, &trackers[..] as _).execute(&mut **tx).await?;
    }
    Ok(())
}

async fn delete_catalog(
    tx: &mut PgTransaction<'_>,
    namespace: &str,
    name: Option<&str>,
    user: &Login,
) -> Result<bool, AttributeError> {
    let mut write = tx.begin().await?;
    let Some(root) = PgAttributes.lock_namespace(&mut write, namespace).await? else {
        return Ok(false);
    };
    let ids = sqlx::query_scalar!("SELECT id FROM attribute_types WHERE namespace_id = $1 AND ($2::text IS NULL OR name = $2) ORDER BY id FOR UPDATE", root, name)
        .fetch_all(&mut *write).await?;
    if name.is_some() && ids.is_empty() {
        return Ok(false);
    }
    // Multiple binaries and types still produce only one package revision.
    // Project first prevents a lock upgrade after locking one of its packages.
    let owners = sqlx::query!(
        "SELECT DISTINCT project_id, package_id FROM attribute_instances
        WHERE type_id = ANY($1) ORDER BY project_id, package_id NULLS FIRST",
        &ids[..]
    )
    .fetch_all(&mut *write)
    .await?;
    for row in &owners {
        let owner = row
            .package_id
            .map_or(MetaOwner::Project(row.project_id), MetaOwner::Package);
        lock_owner(&mut write, owner, Visibility::IncludeDeleted).await?;
    }
    if name.is_some() {
        sqlx::query!("DELETE FROM attribute_types WHERE id = ANY($1)", &ids[..])
            .execute(&mut *write)
            .await?;
    } else {
        sqlx::query!("DELETE FROM attribute_namespaces WHERE id = $1", root)
            .execute(&mut *write)
            .await?;
    }
    for row in owners {
        snapshot(&mut write, row.project_id, row.package_id, user).await?;
    }
    write.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_targets_are_qualified_by_namespace_and_binary() {
        let mut batch: Attributes = xml::from_str_strict(
            r#"<attributes>
            <attribute namespace="A" name="Flag"/>
            <attribute namespace="B" name="Flag"/>
            <attribute namespace="A" name="Flag" binary="tool"/>
        </attributes>"#,
        )
        .expect("scoped flags");
        assert_eq!(
            batch_keys(&batch).expect("distinct targets").0,
            ["A", "B", "A"]
        );
        batch.attributes[2].binary = None;
        batch.attributes[2].values.push("different".into());
        assert!(matches!(
            batch_keys(&batch),
            Err(AttributeError::Invalid(_))
        ));
    }
}
