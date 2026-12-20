//! XPath predicates and XML collections for OBS search endpoints.

use std::fmt::{self, Write as _};

use obsr_model::xml::RevisionList;
use obsr_model::xml::revision::Revision;
use reqwest::Method;
use serde::Deserialize;
use thiserror::Error;

use super::Remote;
use crate::api::{ApiClient, ApiError, QueryValue, RequestBody};

/// Comparison used for the search term, independent of other filters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TextMatch {
    /// Compare for equality.
    #[default]
    Exact,
    /// Match a substring.
    Substring,
}

/// Explicit source metadata fields to match.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TextFields {
    /// Search by project or package name.
    pub name: bool,
    /// Search by title.
    pub title: bool,
    /// Search by description.
    pub description: bool,
}

/// An identity found in project or package role metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Principal<'a> {
    /// A user login.
    Person(&'a str),
    /// A group name.
    Group(&'a str),
}

impl<'a> Principal<'a> {
    /// User login or group name.
    pub fn name(self) -> &'a str {
        match self {
            Self::Person(name) | Self::Group(name) => name,
        }
    }

    /// Element identifying the association in search metadata.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Person(_) => "person",
            Self::Group(_) => "group",
        }
    }

    fn identity_field(self) -> &'static str {
        match self {
            Self::Person(_) => "@userid",
            Self::Group(_) => "@groupid",
        }
    }
}

/// OBS roles available as CLI search filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The bugowner role.
    Bugowner,
    /// The maintainer role.
    Maintainer,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bugowner => "bugowner",
            Self::Maintainer => "maintainer",
        })
    }
}

/// A principal and optional role on the same association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleFilter<'a> {
    /// Match a person's login or a group's name.
    pub principal: Principal<'a>,
    /// Restrict the match to this role.
    pub role: Option<Role>,
}

/// Filters for project and package metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceSearch<'a> {
    /// Text to match in the selected fields.
    pub term: &'a str,
    /// Explicitly selected text fields.
    pub fields: TextFields,
    /// Comparison for the text fields.
    pub matching: TextMatch,
    /// Include matches by a person or group association.
    pub role: Option<RoleFilter<'a>>,
    /// Require an attribute instance by its `namespace:name`.
    pub attribute: Option<&'a str>,
}

/// Filters for published binaries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BinarySearch<'a> {
    /// Name of the binary to match.
    pub name: &'a str,
    /// Comparison for the binary name.
    pub matching: TextMatch,
    /// Project in the binary's published repository path.
    pub base_project: Option<&'a str>,
    /// Version, version-release, or version with the trailing release separator.
    pub version: Option<&'a str>,
}

/// A value containing both XPath quote characters.
#[derive(Debug, Error)]
#[error("search values cannot contain both single and double quotes")]
pub struct InvalidLiteral;

/// An OBS search predicate assembled from supported fields and literal values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchPredicate(String);

impl SearchPredicate {
    /// Assemble a predicate for project or package metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if a search value cannot be quoted.
    pub fn source(query: SourceSearch<'_>) -> Result<Self, InvalidLiteral> {
        let term = Literal::new(query.term)?;
        let mut predicate = String::new();
        let mut alternatives = 0;
        let fields = query.fields;
        let explicit = [
            (fields.title, "title"),
            (fields.description, "description"),
            (fields.name, "@name"),
        ];
        let default = [(true, "@name"), (true, "title"), (true, "description")];
        let fields =
            if fields == TextFields::default() && query.role.is_none() && query.attribute.is_none()
            {
                default
            } else {
                explicit
            };
        for (enabled, field) in fields {
            if enabled {
                join(&mut predicate, " or ");
                compare(&mut predicate, field, term, query.matching);
                alternatives += 1;
            }
        }

        if let Some(RoleFilter { principal, role }) = query.role {
            let kind = principal.kind();
            let id = principal.identity_field();
            let identity = Literal::new(principal.name())?;
            if let Some(role) = role {
                if !predicate.is_empty() {
                    // osc also accepts a text match from an explicit scope, but
                    // still requires the chosen role on that object's metadata.
                    parenthesize(&mut predicate);
                    write!(predicate, " and {kind}/@role = '{role}'")
                        .expect("writing to a String cannot fail");
                    parenthesize(&mut predicate);
                }
                join(&mut predicate, " or ");
                write!(predicate, "{kind}[{id} = {identity} and @role = '{role}']")
                    .expect("writing to a String cannot fail");
            } else {
                join(&mut predicate, " or ");
                write!(predicate, "{kind}/{id} = {identity}")
                    .expect("writing to a String cannot fail");
            }
            alternatives += 1;
        }

        if let Some(attribute) = query.attribute {
            if alternatives > 1 {
                parenthesize(&mut predicate);
            }
            join(&mut predicate, " and ");
            compare(
                &mut predicate,
                "attribute/@name",
                Literal::new(attribute)?,
                TextMatch::Exact,
            );
        }
        Ok(Self(predicate))
    }

    /// Assemble a predicate for published binaries.
    ///
    /// # Errors
    ///
    /// Returns an error if a search value cannot be quoted.
    pub fn binary(query: BinarySearch<'_>) -> Result<Self, InvalidLiteral> {
        let mut predicate = String::new();
        compare(
            &mut predicate,
            "@name",
            Literal::new(query.name)?,
            query.matching,
        );
        if let Some(base_project) = query.base_project {
            predicate.push_str(" and ");
            compare(
                &mut predicate,
                "path/@project",
                Literal::new(base_project)?,
                TextMatch::Exact,
            );
        }
        if let Some(version) = query.version {
            let (field, value) = match version.rsplit_once('-') {
                Some((prefix, "")) if !prefix.is_empty() => ("@version", prefix),
                Some((prefix, _)) if !prefix.is_empty() => ("@versrel", version),
                _ => ("@version", version),
            };
            predicate.push_str(" and ");
            compare(
                &mut predicate,
                field,
                Literal::new(value)?,
                TextMatch::Exact,
            );
        }
        Ok(Self(predicate))
    }
}

#[derive(Clone, Copy)]
struct Literal<'a> {
    value: &'a str,
    quote: char,
}

impl<'a> Literal<'a> {
    fn new(value: &'a str) -> Result<Self, InvalidLiteral> {
        let quote = if value.contains('\'') {
            if value.contains('"') {
                return Err(InvalidLiteral);
            }
            '"'
        } else {
            '\''
        };
        Ok(Self { value, quote })
    }
}

impl fmt::Display for Literal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{quote}{value}{quote}",
            quote = self.quote,
            value = self.value
        )
    }
}

fn compare(predicate: &mut String, field: &str, value: Literal<'_>, matching: TextMatch) {
    match matching {
        TextMatch::Exact => write!(predicate, "{field} = {value}"),
        TextMatch::Substring => write!(predicate, "contains({field}, {value})"),
    }
    .expect("writing to a String cannot fail");
}

fn join(predicate: &mut String, separator: &str) {
    if !predicate.is_empty() {
        predicate.push_str(separator);
    }
}

fn parenthesize(predicate: &mut String) {
    predicate.insert(0, '(');
    predicate.push(')');
}

/// A matching project from the full metadata search endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ProjectMatch {
    /// Project name.
    #[serde(rename = "@name")]
    pub name: String,
    /// Display title, if present.
    pub title: Option<String>,
}

/// A matching package from the full metadata search endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct PackageMatch {
    /// Owning project.
    #[serde(rename = "@project")]
    pub project: String,
    /// Source package name.
    #[serde(rename = "@name")]
    pub name: String,
    /// Display title, if present.
    pub title: Option<String>,
}

/// A published binary from the binary ID search endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct BinaryMatch {
    /// Publishing project.
    #[serde(rename = "@project")]
    pub project: String,
    /// Source package, if the publication has one.
    #[serde(rename = "@package")]
    pub package: Option<String>,
    /// Publishing repository.
    #[serde(rename = "@repository")]
    pub repository: Option<String>,
    /// Binary architecture, if supplied by the server.
    #[serde(rename = "@arch")]
    pub arch: Option<String>,
    /// Binary version, if supplied by the server.
    #[serde(rename = "@version")]
    pub version: Option<String>,
    /// Binary release, if supplied by the server.
    #[serde(rename = "@release")]
    pub release: Option<String>,
    /// Published path reported by the backend.
    #[serde(rename = "@filepath")]
    pub filepath: String,
}

#[derive(Deserialize)]
enum SearchDocument {
    #[serde(rename = "collection")]
    Collection(Collection),
}

#[derive(Deserialize)]
struct Collection {
    #[serde(rename = "project", default)]
    projects: Vec<ProjectMatch>,
    #[serde(rename = "package", default)]
    packages: Vec<PackageMatch>,
    #[serde(rename = "binary", default)]
    binaries: Vec<BinaryMatch>,
}

#[derive(Deserialize)]
enum HistoryDocument {
    #[serde(rename = "revisionlist")]
    History(RevisionList),
}

impl Remote<'_> {
    /// Find projects, including display metadata.
    ///
    /// # Errors
    ///
    /// Returns a request or XML decoding error.
    pub async fn search_projects(
        &self,
        predicate: &SearchPredicate,
    ) -> Result<Vec<ProjectMatch>, ApiError> {
        Ok(self
            .collection(&["search", "project"], predicate)
            .await?
            .projects)
    }

    /// Find source packages, including display metadata.
    ///
    /// # Errors
    ///
    /// Returns a request or XML decoding error.
    pub async fn search_packages(
        &self,
        predicate: &SearchPredicate,
    ) -> Result<Vec<PackageMatch>, ApiError> {
        Ok(self
            .collection(&["search", "package"], predicate)
            .await?
            .packages)
    }

    /// Find binary packages in the current published snapshots.
    ///
    /// # Errors
    ///
    /// Returns a request or XML decoding error.
    pub async fn search_binaries(
        &self,
        predicate: &SearchPredicate,
    ) -> Result<Vec<BinaryMatch>, ApiError> {
        Ok(self
            .collection(&["search", "published", "binary", "id"], predicate)
            .await?
            .binaries)
    }

    /// Read the latest source revision by timestamp for a package search result.
    ///
    /// # Errors
    ///
    /// Returns a request or XML decoding error.
    pub async fn search_source_revision(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<Revision>, ApiError> {
        let response = self
            .send(
                Method::GET,
                &["source", project, package, "_history"],
                &[],
                RequestBody::Empty,
            )
            .await?;
        let HistoryDocument::History(history) = ApiClient::decode_xml(response).await?;
        Ok(history
            .revisions
            .into_iter()
            .rev()
            .max_by_key(|revision| revision.time))
    }

    async fn collection(
        &self,
        path: &[&str],
        predicate: &SearchPredicate,
    ) -> Result<Collection, ApiError> {
        let response = self
            .send(
                Method::GET,
                path,
                &[("match", QueryValue::Text(&predicate.0))],
                RequestBody::Empty,
            )
            .await?;
        let SearchDocument::Collection(collection) = ApiClient::decode_xml(response).await?;
        Ok(collection)
    }
}
