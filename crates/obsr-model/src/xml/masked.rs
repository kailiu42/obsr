use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

const HIDDEN_MARKER: &str = "---";

/// An OBS XML scalar whose value may be masked.
///
/// `---` always decodes as [`Masked::Hidden`], even when the underlying type
/// accepts it as a valid value (for example, [`crate::types::RepoName`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Masked<T> {
    /// The value is masked on the wire.
    Hidden,
    /// The visible, typed value.
    Value(T),
}

impl<T> Masked<T> {
    /// Borrows the value if it is visible.
    #[must_use]
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Hidden => None,
            Self::Value(value) => Some(value),
        }
    }

    /// Returns whether the value is masked.
    #[must_use]
    pub fn is_hidden(&self) -> bool {
        matches!(self, Self::Hidden)
    }
}

impl<T> From<T> for Masked<T> {
    fn from(value: T) -> Self {
        Self::Value(value)
    }
}

impl<T: FromStr> FromStr for Masked<T> {
    type Err = T::Err;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == HIDDEN_MARKER {
            Ok(Self::Hidden)
        } else {
            text.parse().map(Self::Value)
        }
    }
}

impl<T: Serialize> Serialize for Masked<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Hidden => serializer.serialize_str(HIDDEN_MARKER),
            Self::Value(value) => value.serialize(serializer),
        }
    }
}

struct Scalar<T>(PhantomData<T>);

impl<'de, T: FromStr> de::Visitor<'de> for Scalar<T>
where
    T::Err: fmt::Display,
{
    type Value = Masked<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an OBS XML scalar or the masking marker (---)")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        text.parse().map_err(E::custom)
    }
}

impl<'de, T: FromStr> Deserialize<'de> for Masked<T>
where
    T::Err: fmt::Display,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(Scalar(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{types::RepoName, xml};

    #[derive(Serialize, Deserialize)]
    #[serde(rename = "repository")]
    struct Repository {
        #[serde(rename = "@name")]
        name: Masked<RepoName>,
    }

    #[test]
    fn masked_repository_round_trips() {
        for (input, expected) in [
            ("<repository name=\"---\"/>\n", Masked::Hidden),
            (
                "<repository name=\"standard\"/>\n",
                RepoName::from_str("standard")
                    .expect("standard is a valid repository name")
                    .into(),
            ),
        ] {
            let repo: Repository = xml::from_str(input).expect("repository XML must decode");
            assert_eq!(repo.name, expected, "input: {input}");
            assert_eq!(
                xml::to_string(&repo).expect("repository XML must encode"),
                input
            );
        }
    }

    #[test]
    fn masked_repository_rejects_invalid_name() {
        let result = xml::from_str::<Repository>(r#"<repository name="bad:repo"/>"#);
        assert!(result.is_err(), "a repository name cannot contain a colon");
    }
}
