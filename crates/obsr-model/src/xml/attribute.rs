//! OBS attribute namespaces, type definitions, and source metadata.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use crate::types::{GroupTitle, LocalRole, Login};

/// The metadata for an attribute namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "namespace")]
pub struct Namespace {
    /// The namespace identifier.
    #[serde(rename = "@name")]
    pub name: String,
    /// Rules for modifying this namespace, in wire order.
    #[serde(
        rename = "modifiable_by",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "namespace_rules"
    )]
    pub modifiable_by: Vec<Rule>,
}

/// The metadata for one attribute type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "definition")]
pub struct Definition {
    /// The type's namespace identifier.
    #[serde(rename = "@namespace")]
    pub namespace: String,
    /// The type's name within its namespace.
    #[serde(rename = "@name")]
    pub name: String,
    /// An optional description of the attribute.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Configured default values, in wire order.
    #[serde(
        rename = "default",
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "value_list"
    )]
    pub defaults: Vec<String>,
    /// Configured allowed values, in wire order.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "value_list")]
    pub allowed: Vec<String>,
    /// The exact value count, or no count constraint when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    /// Whether issues can be associated with instances of this type.
    #[serde(
        default,
        skip_serializing_if = "std::ops::Not::not",
        with = "issue_list"
    )]
    pub issue_list: bool,
    /// Rules for modifying attributes of this type, in wire order.
    #[serde(
        rename = "modifiable_by",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "rules"
    )]
    pub modifiable_by: Vec<Rule>,
}

/// One modification rule, retaining the principals named on the same element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "modifiable_by")]
pub struct Rule {
    /// A user identified by login.
    #[serde(rename = "@user", skip_serializing_if = "Option::is_none")]
    pub user: Option<Login>,
    /// A group identified by title.
    #[serde(rename = "@group", skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupTitle>,
    /// A local role, permitted only in type definitions.
    #[serde(rename = "@role", skip_serializing_if = "Option::is_none")]
    pub role: Option<LocalRole>,
}

/// The collection of source attributes in an `_attribute` document.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename = "attributes")]
pub struct Attributes {
    /// Attribute instances in wire order.
    #[serde(rename = "attribute", default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<Attribute>,
}

/// One attribute instance at project, package, or binary scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "attribute")]
pub struct Attribute {
    /// The type's namespace identifier.
    #[serde(rename = "@namespace")]
    pub namespace: String,
    /// The type's name within its namespace.
    #[serde(rename = "@name")]
    pub name: String,
    /// The binary name if this instance is scoped to a binary.
    #[serde(rename = "@binary", skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// Stored values in wire order; an empty value is not an omitted value.
    #[serde(rename = "value", default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    /// Associated issues in wire order.
    #[serde(rename = "issue", default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<Issue>,
}

/// An issue attached to a source attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "issue")]
pub struct Issue {
    /// The issue identifier in its tracker.
    #[serde(rename = "@name")]
    pub name: String,
    /// The OBS name of the issue tracker.
    #[serde(rename = "@tracker")]
    pub tracker: String,
}

fn rules<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Rule>, D::Error> {
    let rules = Vec::<Rule>::deserialize(deserializer)?;
    if rules
        .iter()
        .any(|rule| rule.user.is_none() && rule.group.is_none() && rule.role.is_none())
    {
        return Err(D::Error::custom("modifiable_by must specify a principal"));
    }
    Ok(rules)
}

fn namespace_rules<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Rule>, D::Error> {
    let rules = rules(deserializer)?;
    if rules.iter().any(|rule| rule.role.is_some()) {
        return Err(D::Error::custom(
            "namespace modifiable_by cannot specify a role",
        ));
    }
    Ok(rules)
}

mod value_list {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Values<T> {
        #[serde(rename = "value", default)]
        values: T,
    }

    pub(super) fn serialize<S: Serializer>(
        values: &[String],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Values { values }.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<String>, D::Error> {
        Ok(Values::deserialize(deserializer)?.values)
    }
}

mod issue_list {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    struct Marker {}

    pub(super) fn serialize<S: Serializer>(_: &bool, serializer: S) -> Result<S::Ok, S::Error> {
        Marker {}.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<bool, D::Error> {
        Marker::deserialize(deserializer).map(|_| true)
    }
}
