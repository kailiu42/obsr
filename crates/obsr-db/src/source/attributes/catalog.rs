use std::collections::HashMap;

use obsr_model::types::{GroupTitle, LocalRole, Login};
use obsr_model::xml::attribute::{Definition, Namespace, Rule, ValueList};
use serde::Deserialize as _;
use serde::de::value::{Error as DeserializeError, StrDeserializer};
use sqlx::{Acquire as _, PgTransaction};

use super::{AttributeError, PgAttributes};

impl PgAttributes {
    /// Creates a namespace or replaces its rules without changing its identity.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, unknown rule principals, or a database failure.
    pub async fn put_namespace(
        &self,
        tx: &mut PgTransaction<'_>,
        namespace: &Namespace,
    ) -> Result<(), AttributeError> {
        validate_name(&namespace.name)?;
        let mut put = tx.begin().await?;
        let id = sqlx::query_scalar!(
            "INSERT INTO attribute_namespaces (name) VALUES ($1)
             ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
             RETURNING id",
            namespace.name,
        )
        .fetch_one(&mut *put)
        .await?;
        replace_rules(&mut put, RuleOwner::Namespace(id), &namespace.modifiable_by).await?;
        put.commit().await?;
        Ok(())
    }

    /// Creates a definition or replaces its fields and rules without changing its identity.
    /// Empty value lists are stored as absent.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing namespace, invalid input, unknown rule principals, or
    /// a database failure.
    pub async fn put_definition(
        &self,
        tx: &mut PgTransaction<'_>,
        definition: &Definition,
    ) -> Result<(), AttributeError> {
        validate_name(&definition.namespace)?;
        validate_name(&definition.name)?;
        let mut put = tx.begin().await?;
        let namespace_id = self
            .lock_namespace(&mut put, &definition.namespace)
            .await?
            .ok_or(AttributeError::NotFound)?;
        let id = sqlx::query_scalar!(
            "INSERT INTO attribute_types
                 (namespace_id, name, description, value_count, allowed, defaults, issue_list)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (namespace_id, name) DO UPDATE SET
                 description = EXCLUDED.description,
                 value_count = EXCLUDED.value_count,
                 allowed = EXCLUDED.allowed,
                 defaults = EXCLUDED.defaults,
                 issue_list = EXCLUDED.issue_list
             RETURNING id",
            namespace_id,
            definition.name,
            definition.description.as_deref(),
            definition.count.map(i64::from),
            definition
                .allowed
                .as_ref()
                .map(|list| list.values.as_slice())
                .unwrap_or_default(),
            definition
                .defaults
                .as_ref()
                .map(|list| list.values.as_slice())
                .unwrap_or_default(),
            definition.issue_list,
        )
        .fetch_one(&mut *put)
        .await?;
        replace_rules(
            &mut put,
            RuleOwner::Definition(id),
            &definition.modifiable_by,
        )
        .await?;
        put.commit().await?;
        Ok(())
    }

    /// Lists namespaces and their ordered rules, holding shared namespace locks for `tx`.
    ///
    /// If reading both namespaces and definitions, call this first to acquire the locks
    /// in namespace ID order. Catalog mutations should instead take exclusive locks first.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid stored rules or a database failure.
    pub async fn namespaces(
        &self,
        tx: &mut PgTransaction<'_>,
    ) -> Result<Vec<Namespace>, AttributeError> {
        let rows = sqlx::query!("SELECT id, name FROM attribute_namespaces ORDER BY id FOR SHARE")
            .fetch_all(&mut **tx)
            .await?;
        let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
        // A statement that waits for a lock may have a snapshot older than the rule changes.
        let mut rules = read_rules(tx, RuleOwner::Namespace(&ids)).await?;
        let mut namespaces: Vec<_> = rows
            .into_iter()
            .map(|row| Namespace {
                name: row.name,
                modifiable_by: rules.remove(&row.id).unwrap_or_default(),
            })
            .collect();
        namespaces.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(namespaces)
    }

    /// Lists definitions and ordered rules while holding a shared lock on their namespace.
    ///
    /// The namespace lock lasts until `tx` ends, so the caller can authorize an attribute write
    /// in the same transaction against the returned rules.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing namespace, invalid stored data, or a database failure.
    pub async fn definitions(
        &self,
        tx: &mut PgTransaction<'_>,
        namespace: &str,
    ) -> Result<Vec<Definition>, AttributeError> {
        let namespace_id = sqlx::query_scalar!(
            "SELECT id FROM attribute_namespaces WHERE name = $1 FOR SHARE",
            namespace,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AttributeError::NotFound)?;
        let rows = sqlx::query!(
            "SELECT id, name, description, value_count, allowed, defaults, issue_list
             FROM attribute_types WHERE namespace_id = $1 ORDER BY name",
            namespace_id,
        )
        .fetch_all(&mut **tx)
        .await?;
        let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
        let mut rules = read_rules(tx, RuleOwner::Definition(&ids)).await?;
        rows.into_iter()
            .map(|row| {
                let count = row
                    .value_count
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| AttributeError::Invalid("invalid stored attribute count"))?;
                Ok(Definition {
                    namespace: namespace.to_owned(),
                    name: row.name,
                    description: row.description,
                    count,
                    allowed: stored_value_list(row.allowed),
                    defaults: stored_value_list(row.defaults),
                    issue_list: row.issue_list,
                    modifiable_by: rules.remove(&row.id).unwrap_or_default(),
                })
            })
            .collect()
    }

    /// Locks a namespace exclusively before authorizing a catalog mutation.
    /// Returns `None` if the namespace does not exist.
    ///
    /// # Errors
    /// Returns database failures.
    pub async fn lock_namespace(
        &self,
        tx: &mut PgTransaction<'_>,
        namespace: &str,
    ) -> Result<Option<i64>, AttributeError> {
        Ok(sqlx::query_scalar!(
            "SELECT id FROM attribute_namespaces WHERE name = $1 FOR UPDATE",
            namespace,
        )
        .fetch_optional(&mut **tx)
        .await?)
    }
}

fn stored_value_list(values: Vec<String>) -> Option<ValueList> {
    (!values.is_empty()).then_some(ValueList { values })
}

enum RuleOwner<T> {
    Namespace(T),
    Definition(T),
}

impl<T> RuleOwner<T> {
    fn ids(self) -> (Option<T>, Option<T>) {
        match self {
            Self::Namespace(ids) => (Some(ids), None),
            Self::Definition(ids) => (None, Some(ids)),
        }
    }
}

fn validate_name(name: &str) -> Result<(), AttributeError> {
    if name.is_empty() {
        return Err(AttributeError::Invalid("empty attribute name"));
    }
    Ok(())
}

async fn replace_rules(
    tx: &mut PgTransaction<'_>,
    owner: RuleOwner<i64>,
    rules: &[Rule],
) -> Result<(), AttributeError> {
    let (namespace_id, type_id) = owner.ids();
    sqlx::query!(
        "DELETE FROM attribute_rules WHERE namespace_id = $1 OR type_id = $2",
        namespace_id,
        type_id,
    )
    .execute(&mut **tx)
    .await?;
    if rules.is_empty() {
        return Ok(());
    }

    let mut users = Vec::with_capacity(rules.len());
    let mut groups = Vec::with_capacity(rules.len());
    let mut roles = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.user.is_none() && rule.group.is_none() && rule.role.is_none() {
            return Err(AttributeError::Invalid("empty attribute rule"));
        }
        if namespace_id.is_some() && rule.role.is_some() {
            return Err(AttributeError::Invalid(
                "namespace rules cannot include a role",
            ));
        }
        users.push(rule.user.as_ref().map(Login::as_str));
        groups.push(rule.group.as_ref().map(GroupTitle::as_str));
        roles.push(rule.role.map(LocalRole::as_str));
    }
    let inserted = sqlx::query!(
        "INSERT INTO attribute_rules (namespace_id, type_id, position, user_id, group_id, role)
         SELECT $1, $2, input.position - 1, u.id, g.id, input.role
         FROM unnest($3::text[], $4::text[], $5::text[]) WITH ORDINALITY
             AS input(login, title, role, position)
         LEFT JOIN users u ON u.login = input.login
         LEFT JOIN groups g ON g.title = input.title
         WHERE (input.login IS NULL OR u.id IS NOT NULL)
           AND (input.title IS NULL OR g.id IS NOT NULL)",
        namespace_id,
        type_id,
        &users[..] as _,
        &groups[..] as _,
        &roles[..] as _,
    )
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() != rules.len() as u64 {
        return Err(AttributeError::Invalid(
            "unknown attribute rule user or group",
        ));
    }
    Ok(())
}

async fn read_rules(
    tx: &mut PgTransaction<'_>,
    owner: RuleOwner<&[i64]>,
) -> Result<HashMap<i64, Vec<Rule>>, AttributeError> {
    let (namespace_ids, type_ids) = owner.ids();
    if namespace_ids.or(type_ids).is_some_and(<[i64]>::is_empty) {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query!(
        r#"
        SELECT COALESCE(r.namespace_id, r.type_id) AS "owner_id!",
               u.login AS "login?", g.title AS "title?", r.role
        FROM attribute_rules r
        LEFT JOIN users u ON u.id = r.user_id
        LEFT JOIN groups g ON g.id = r.group_id
        WHERE r.namespace_id = ANY($1::bigint[]) OR r.type_id = ANY($2::bigint[])
        ORDER BY "owner_id!", r.position
        "#,
        namespace_ids as _,
        type_ids as _,
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut rules: HashMap<i64, Vec<Rule>> = HashMap::new();
    for row in rows {
        let user = row
            .login
            .map(Login::try_from)
            .transpose()
            .map_err(|_| AttributeError::Invalid("invalid stored attribute rule user"))?;
        let group = row
            .title
            .map(GroupTitle::try_from)
            .transpose()
            .map_err(|_| AttributeError::Invalid("invalid stored attribute rule group"))?;
        let role = row
            .role
            .as_deref()
            .map(|role| LocalRole::deserialize(StrDeserializer::<DeserializeError>::new(role)))
            .transpose()
            .map_err(|_| AttributeError::Invalid("invalid stored attribute rule role"))?;
        rules
            .entry(row.owner_id)
            .or_default()
            .push(Rule { user, group, role });
    }
    Ok(rules)
}
