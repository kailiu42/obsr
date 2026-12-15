use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap},
};

use axum::{
    http::{StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};
use obsr_db::source::{
    attributes::{AttributeError, PgAttributes, Scope},
    meta_revisions::{MetaFileName, MetaOwner, MetaRevisionRepository, PgMetaRevisions},
    revisions::RevisionSelector,
};
use obsr_model::{
    types::{Rev, RevSpec, SrcMd5},
    xml::{
        self,
        attribute::{Attribute, Attributes, Definition, Issue},
    },
};
use serde::{Serialize, Serializer};
use sqlx::PgTransaction;
use url::form_urlencoded;

use crate::error::{ApiError, XML_CONTENT_TYPE};

use super::{db, invalid, load_definition};

#[derive(Default)]
struct ReadQuery<'query> {
    revision: Option<Cow<'query, str>>,
    binary: Option<Cow<'query, str>>,
    history: bool,
    with_project: bool,
    with_default: bool,
}

impl<'query> ReadQuery<'query> {
    fn parse(raw: Option<&'query str>) -> Self {
        let mut query = Self::default();
        // Rails uses presence here, not the string's numeric or boolean value.
        for (name, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
            match name.as_ref() {
                "rev" => {
                    query.revision = Some(value);
                    query.history = true;
                }
                "meta" | "view" => query.history = true,
                "binary" => query.binary = Some(value),
                "with_project" => query.with_project = true,
                "with_default" => query.with_default = true,
                _ => {}
            }
        }
        query
    }
}

/// Renders the current attributes or returns the original file from metadata history.
pub(super) async fn show(
    tx: &mut PgTransaction<'_>,
    scope: &Scope,
    key: Option<(&str, &str)>,
    query: Option<&str>,
) -> Result<Response, ApiError> {
    let query = ReadQuery::parse(query);
    if let Some(binary) = query.binary.as_deref() {
        if binary.chars().any(char::is_control) {
            return Err(invalid("Invalid binary name"));
        }
        if scope.binary.as_deref().is_some_and(|path| path != binary) {
            return Err(invalid("Binary in query does not match the path"));
        }
    }
    let definition = match key {
        Some((namespace, name)) => Some(load_definition(tx, namespace, name).await?),
        None => None,
    };
    if query.history {
        // The backend gets only the owner and revision, not presentation filters.
        let owner = scope
            .package_id
            .map_or(MetaOwner::Project(scope.project_id), MetaOwner::Package);
        return historical(tx, owner, query.revision.as_deref()).await;
    }

    let query_scope;
    let scope = if let Some(binary) = query.binary
        && scope.binary.is_none()
    {
        query_scope = Scope {
            binary: Some(binary.into_owned()),
            ..*scope
        };
        &query_scope
    } else {
        scope
    };
    let mut attributes = current(tx, scope).await?;
    // The binary filter applies to both collections; project instances have no binary.
    if query.with_project && scope.package_id.is_some() && scope.binary.is_none() {
        let project = Scope {
            project_id: scope.project_id,
            package_id: None,
            binary: None,
        };
        attributes.extend(current(tx, &project).await?);
    }
    if let Some((namespace, name)) = key {
        attributes.retain(|item| item.namespace == namespace && item.name == name);
    }
    let mut defaults = Defaults::default();
    if query.with_default {
        defaults.load(tx, &attributes, definition).await?;
    }
    render(&attributes, &defaults)
}

async fn current(tx: &mut PgTransaction<'_>, scope: &Scope) -> Result<Vec<Attribute>, ApiError> {
    if let Some(package_id) = scope.package_id
        && scope.binary.is_none()
    {
        // Exact-scope list(None) would omit the package's binary attributes.
        let Some(file) = PgMetaRevisions
            .read_file(
                tx,
                MetaOwner::Package(package_id),
                RevisionSelector::Latest,
                MetaFileName::Attribute,
            )
            .await
            .map_err(ApiError::internal)?
        else {
            return Ok(Vec::new());
        };
        let content = str::from_utf8(&file.content).map_err(ApiError::internal)?;
        let attributes: Attributes = xml::from_str(content).map_err(ApiError::internal)?;
        Ok(attributes.attributes)
    } else {
        Ok(PgAttributes.list(tx, scope).await.map_err(db)?.attributes)
    }
}

async fn historical(
    tx: &mut PgTransaction<'_>,
    owner: MetaOwner,
    revision: Option<&str>,
) -> Result<Response, ApiError> {
    let digest;
    let selector = match revision {
        None | Some("latest") => RevisionSelector::Latest,
        Some(revision) => {
            // An all-decimal 32-character digest is still a digest.
            if let Ok(parsed) = SrcMd5::try_from(revision) {
                digest = parsed;
                RevisionSelector::SrcMd5(&digest)
            } else {
                let number = revision
                    .parse::<u64>()
                    .ok()
                    .filter(|&number| i64::try_from(number).is_ok());
                if let Some(number) = number
                    && revision.bytes().all(|byte| byte.is_ascii_digit())
                {
                    RevisionSelector::Number(Rev::new(number))
                } else if RevSpec::try_from(revision).is_ok() {
                    return Err(missing_revision(revision));
                } else {
                    return Err(crate::source::invalid("rev"));
                }
            }
        }
    };
    if let Some(file) = PgMetaRevisions
        .read_file(tx, owner, selector, MetaFileName::Attribute)
        .await
        .map_err(ApiError::internal)?
    {
        return Ok(([(CONTENT_TYPE, XML_CONTENT_TYPE)], file.content).into_response());
    }
    if let (Some(revision), RevisionSelector::Number(_)) = (revision, selector)
        && PgMetaRevisions
            .get_tree(tx, owner, selector)
            .await
            .map_err(ApiError::internal)?
            .is_none()
    {
        return Err(missing_revision(revision));
    }
    Err(ApiError::rescued_backend(
        StatusCode::NOT_FOUND,
        "_attribute: no such file",
    ))
}

fn missing_revision(revision: &str) -> ApiError {
    ApiError::rescued_backend(
        StatusCode::NOT_FOUND,
        format!("revision '{revision}' does not exist"),
    )
}

#[derive(Default)]
struct Defaults(HashMap<String, HashMap<String, Vec<String>>>);

impl Defaults {
    async fn load(
        &mut self,
        tx: &mut PgTransaction<'_>,
        attributes: &[Attribute],
        definition: Option<Definition>,
    ) -> Result<(), ApiError> {
        if let Some(definition) = definition {
            if attributes.iter().any(|item| item.values.is_empty()) {
                self.insert(definition);
            }
        } else {
            let namespaces: BTreeSet<_> = attributes
                .iter()
                .filter(|item| item.values.is_empty())
                .map(|item| item.namespace.as_str())
                .collect();
            for namespace in namespaces {
                match PgAttributes.definitions(tx, namespace).await {
                    Ok(definitions) => {
                        for definition in definitions {
                            self.insert(definition);
                        }
                    }
                    // A catalog deletion can commit after the current instances were read.
                    Err(AttributeError::NotFound) => {}
                    Err(error) => return Err(db(error)),
                }
            }
        }
        Ok(())
    }

    fn insert(&mut self, definition: Definition) {
        if let Some(values) = definition.defaults {
            self.0
                .entry(definition.namespace)
                .or_default()
                .insert(definition.name, values.values);
        }
    }

    fn values<'a>(&'a self, item: &'a Attribute) -> &'a [String] {
        if item.values.is_empty() {
            self.0
                .get(&item.namespace)
                .and_then(|names| names.get(&item.name))
                .map_or(&[], Vec::as_slice)
        } else {
            &item.values
        }
    }
}

fn render(attributes: &[Attribute], defaults: &Defaults) -> Result<Response, ApiError> {
    #[derive(Serialize)]
    #[serde(rename = "attributes")]
    struct Wire<'a> {
        #[serde(rename = "attribute")]
        attributes: WireAttributes<'a>,
    }

    crate::xml::response(&Wire {
        attributes: WireAttributes {
            attributes,
            defaults,
        },
    })
}

struct WireAttributes<'a> {
    attributes: &'a [Attribute],
    defaults: &'a Defaults,
}

impl Serialize for WireAttributes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.attributes.iter().map(|item| WireAttribute {
            name: &item.name,
            namespace: &item.namespace,
            binary: item.binary.as_deref(),
            issues: &item.issues,
            values: self.defaults.values(item),
        }))
    }
}

// The normalized DTO writes values first for stored metadata; the frontend
// current collection puts issues first.
#[derive(Serialize)]
struct WireAttribute<'a> {
    #[serde(rename = "@name")]
    name: &'a str,
    #[serde(rename = "@namespace")]
    namespace: &'a str,
    #[serde(rename = "@binary", skip_serializing_if = "Option::is_none")]
    binary: Option<&'a str>,
    #[serde(rename = "issue", skip_serializing_if = "<[Issue]>::is_empty")]
    issues: &'a [Issue],
    #[serde(rename = "value", skip_serializing_if = "<[String]>::is_empty")]
    values: &'a [String],
}
