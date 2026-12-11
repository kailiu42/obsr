//! Person search responses.

use serde::{Deserialize, Serialize};

use super::person::Person;

/// The person-only collection returned by `/search/person`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "collection")]
pub struct PersonCollection {
    /// Total matches before applying the request's offset and limit.
    #[serde(rename = "@matches")]
    pub matches: u64,
    /// The people on this page, in the server's result order.
    #[serde(rename = "person", default, skip_serializing_if = "Vec::is_empty")]
    pub persons: Vec<Person>,
}
