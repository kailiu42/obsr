//! Serde field adapters for the two boolean spellings used on the OBS wire.
//!
//! Use with `#[serde(default, skip_serializing_if = "Option::is_none", with = "...")]`
//! to keep a missing field distinct from an explicit false.

use serde::{Deserialize, Deserializer};

/// An enum with a sentinel for unrecognized children in an ordered XML list.
pub trait UnknownXmlElement {
    /// Returns whether the child is the enum's unknown-element sentinel.
    fn is_unknown(&self) -> bool;
}

/// Retains the encounter order of known children, dropping unknown sentinels.
///
/// # Errors
///
/// Returns the underlying error if the child sequence cannot be decoded.
pub fn without_unknown<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + UnknownXmlElement,
{
    let mut values = Vec::<T>::deserialize(deserializer)?;
    values.retain(|value| !value.is_unknown());
    Ok(values)
}

macro_rules! optional_boolean {
    ($module:ident, $yes:literal, $no:literal, $doc:literal) => {
        #[doc = $doc]
        pub mod $module {
            use serde::{Deserialize, Deserializer, Serializer};

            /// Writes the OBS literal for an optional boolean.
            pub fn serialize<S: Serializer>(
                value: &Option<bool>,
                serializer: S,
            ) -> Result<S::Ok, S::Error> {
                match value {
                    Some(true) => serializer.serialize_str($yes),
                    Some(false) => serializer.serialize_str($no),
                    None => serializer.serialize_none(),
                }
            }

            /// Reads the OBS literal for an optional boolean.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<Option<bool>, D::Error> {
                let text = String::deserialize(deserializer)?;
                match text.as_str() {
                    $yes => Ok(Some(true)),
                    $no => Ok(Some(false)),
                    _ => Err(serde::de::Error::unknown_variant(&text, &[$yes, $no])),
                }
            }
        }
    };
}

optional_boolean!(
    bool01,
    "1",
    "0",
    "BSXML boolean fields encoded as `1` and `0`."
);
optional_boolean!(
    booltf,
    "true",
    "false",
    "Rails boolean fields encoded as `true` and `false`."
);
