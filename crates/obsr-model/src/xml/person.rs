//! User profiles and their watchlists.

use serde::{Deserialize, Serialize};

use super::serde_helpers::UnknownXmlElement;
use crate::types::{GlobalRole, Login, PackageName, ProjectName};

/// A user profile as returned by `/person/<login>` or `/search/person`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "person")]
pub struct Person {
    /// The user's login.
    pub login: Login,
    /// The displayed contact address, which can be empty or omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// The displayed name, which can be empty or omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realname: Option<String>,
    /// The user who owns this subaccount, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<UserRef>,
    /// The account state reported by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The user's server-wide roles in wire order.
    #[serde(rename = "globalrole", default, skip_serializing_if = "Vec::is_empty")]
    pub global_roles: Vec<GlobalRole>,
    /// Whether the account bypasses external authentication; emitted for admins.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::serde_helpers::booltf"
    )]
    pub ignore_auth_services: Option<bool>,
    /// Omitted when the server does not expose the watchlist to the requester.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watchlist: Option<Watchlist>,
}

/// A reference to a user by login, not by database ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRef {
    /// The upstream `userid` attribute contains the login.
    #[serde(rename = "@userid")]
    pub login: Login,
}

/// Projects, packages and requests watched by an account.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename = "watchlist")]
pub struct Watchlist {
    /// The schema permits entry kinds to be interleaved.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub entries: Vec<WatchEntry>,
}

/// An entry in a watchlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WatchEntry {
    /// A project watched as a whole.
    Project {
        /// The name of the project.
        #[serde(rename = "@name")]
        name: ProjectName,
    },
    /// A watched package within a project.
    Package {
        /// The package name.
        #[serde(rename = "@name")]
        name: PackageName,
        /// The project containing the package.
        #[serde(rename = "@project")]
        project: ProjectName,
    },
    /// A watched request.
    Request {
        /// The request number as supplied by the XML contract.
        #[serde(rename = "@number")]
        number: String,
    },
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for WatchEntry {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}
