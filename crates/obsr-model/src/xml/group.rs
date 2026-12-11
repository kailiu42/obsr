//! Group profiles and membership.

use serde::{Deserialize, Serialize};

use super::person::UserRef;
use crate::types::GroupTitle;

/// A group profile as returned by `/group/<title>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "group")]
pub struct Group {
    /// The group's title, used as its identifier.
    pub title: GroupTitle,
    /// The displayed contact address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Users permitted to manage the group.
    #[serde(rename = "maintainer", default, skip_serializing_if = "Vec::is_empty")]
    pub maintainers: Vec<UserRef>,
    /// The required `<person>` wrapper, even when the group has no members.
    #[serde(rename = "person")]
    pub members: GroupMembers,
}

/// The users inside a group's membership wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GroupMembers {
    /// Members in wire order.
    #[serde(rename = "person", default, skip_serializing_if = "Vec::is_empty")]
    pub persons: Vec<UserRef>,
}
