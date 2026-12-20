//! Source attribute endpoints on an OBS origin.

use std::collections::HashSet;

use obsr_model::xml;
use obsr_model::xml::attribute::{Attribute, Attributes};
use reqwest::{Method, Response};
use serde::Deserialize;

use super::Remote;
use crate::api::{ApiClient, ApiError, QueryValue, RequestBody};

/// The layer on which an attribute is stored.
#[derive(Debug, Clone, Copy)]
pub enum Scope<'a> {
    /// Project.
    Project(&'a str),
    /// Project and source package.
    Package(&'a str, &'a str),
    /// Project, source package, and binary.
    Binary(&'a str, &'a str, &'a str),
}

/// An attribute selected by its qualified name.
#[derive(Debug, Clone, Copy)]
pub struct Name<'a> {
    qualified: &'a str,
    namespace: &'a str,
    local: &'a str,
}

impl<'a> Name<'a> {
    /// Return a name only if it is a single `NAMESPACE:NAME` path segment.
    #[must_use]
    pub fn parse(qualified: &'a str) -> Option<Self> {
        let (namespace, local) = qualified.split_once(':')?;
        if namespace.is_empty()
            || local.is_empty()
            || local.contains(':')
            || qualified.contains('/')
        {
            return None;
        }
        Some(Self {
            qualified,
            namespace,
            local,
        })
    }

    fn instance(self) -> Attribute {
        Attribute {
            namespace: self.namespace.to_owned(),
            name: self.local.to_owned(),
            binary: None,
            values: Vec::new(),
            issues: Vec::new(),
        }
    }
}

/// Optional inheritance requested when displaying attributes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReadOptions {
    /// Include defined defaults.
    pub with_default: bool,
    /// Include project attributes at package scope.
    pub with_project: bool,
}

#[derive(Deserialize)]
enum Document {
    #[serde(rename = "attributes")]
    Attributes(Attributes),
}

impl Remote<'_> {
    /// Return the selected attributes without decoding or reformatting the response.
    ///
    /// # Errors
    ///
    /// Returns request errors.
    pub async fn attribute_get(
        &self,
        scope: Scope<'_>,
        name: Option<Name<'_>>,
        options: ReadOptions,
    ) -> Result<Response, ApiError> {
        let query: &[(&str, QueryValue<'_>)] = match (options.with_default, options.with_project) {
            (true, true) => &[
                ("with_default", QueryValue::Bool(true)),
                ("with_project", QueryValue::Bool(true)),
            ],
            (true, false) => &[("with_default", QueryValue::Bool(true))],
            (false, true) => &[("with_project", QueryValue::Bool(true))],
            (false, false) => &[],
        };
        self.send(
            Method::GET,
            scope.path(name).as_slice(),
            query,
            RequestBody::Empty,
        )
        .await
    }

    /// Replace values at the selected layer, retaining the supplied order and duplicates.
    ///
    /// # Errors
    ///
    /// Returns XML encoding or request errors.
    pub async fn attribute_replace<'value>(
        &self,
        scope: Scope<'_>,
        name: Name<'_>,
        values: impl Iterator<Item = &'value str>,
    ) -> Result<Response, ApiError> {
        let mut attribute = name.instance();
        attribute.values = values.map(str::to_owned).collect();
        self.post_attribute(scope, attribute).await
    }

    /// Append new values once each without changing values or issues already present.
    ///
    /// # Errors
    ///
    /// Returns read, XML, or write errors. If the read fails no write is attempted.
    pub async fn attribute_add<'value>(
        &self,
        scope: Scope<'_>,
        name: Name<'_>,
        values: impl Iterator<Item = &'value str>,
    ) -> Result<Response, ApiError> {
        let response = self
            .attribute_get(scope, None, ReadOptions::default())
            .await?;
        let Document::Attributes(current) = ApiClient::decode_xml(response).await?;
        let mut attribute = current
            .attributes
            .into_iter()
            .find(|item| {
                item.namespace == name.namespace
                    && item.name == name.local
                    && item.binary.as_deref() == scope.binary()
            })
            .unwrap_or_else(|| name.instance());
        let additions: Vec<_> = {
            let mut seen: HashSet<&str> = attribute.values.iter().map(String::as_str).collect();
            values
                .filter(|&value| seen.insert(value))
                .map(str::to_owned)
                .collect()
        };
        attribute.values.extend(additions);
        self.post_attribute(scope, attribute).await
    }

    /// Delete exactly the named attribute at the selected layer.
    ///
    /// # Errors
    ///
    /// Returns request errors.
    pub async fn attribute_delete(
        &self,
        scope: Scope<'_>,
        name: Name<'_>,
    ) -> Result<Response, ApiError> {
        self.send(
            Method::DELETE,
            scope.path(Some(name)).as_slice(),
            &[],
            RequestBody::Empty,
        )
        .await
    }

    async fn post_attribute(
        &self,
        scope: Scope<'_>,
        mut attribute: Attribute,
    ) -> Result<Response, ApiError> {
        // The endpoint path applies the binary scope to the replacement.
        attribute.binary = None;
        let xml = xml::to_string(&Attributes {
            attributes: vec![attribute],
        })?;
        self.send(
            Method::POST,
            scope.path(None).as_slice(),
            &[],
            RequestBody::bytes(xml.into_bytes()),
        )
        .await
    }
}

impl<'a> Scope<'a> {
    fn binary(self) -> Option<&'a str> {
        match self {
            Self::Binary(_, _, binary) => Some(binary),
            _ => None,
        }
    }

    fn path(self, name: Option<Name<'a>>) -> AttributePath<'a> {
        let (mut parts, mut len) = match self {
            Self::Project(project) => (["source", project, "_attribute", "", "", ""], 3),
            Self::Package(project, package) => {
                (["source", project, package, "_attribute", "", ""], 4)
            }
            Self::Binary(project, package, binary) => {
                (["source", project, package, binary, "_attribute", ""], 5)
            }
        };
        if let Some(name) = name {
            parts[len] = name.qualified;
            len += 1;
        }
        AttributePath { parts, len }
    }
}

struct AttributePath<'a> {
    parts: [&'a str; 6],
    len: usize,
}

impl<'a> AttributePath<'a> {
    fn as_slice(&self) -> &[&'a str] {
        &self.parts[..self.len]
    }
}
