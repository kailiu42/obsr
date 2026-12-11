use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// An OBS XML scalar for which the backend can send an explicit empty value.
///
/// Use `Option<WireValue<T>>` when an omitted field must be distinguishable
/// from a field the backend sent but could not populate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireValue<T> {
    /// The backend sent an empty attribute or element.
    Empty,
    /// The backend supplied a typed value.
    Value(T),
}

impl<T: Serialize> Serialize for WireValue<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Empty => serializer.serialize_str(""),
            Self::Value(value) => value.serialize(serializer),
        }
    }
}

struct Scalar<T>(PhantomData<T>);

impl<'de, T: FromStr> de::Visitor<'de> for Scalar<T>
where
    T::Err: fmt::Display,
{
    type Value = WireValue<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an OBS XML scalar or an empty value")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        if text.is_empty() {
            Ok(WireValue::Empty)
        } else {
            text.parse().map(WireValue::Value).map_err(E::custom)
        }
    }
}

impl<'de, T: FromStr> Deserialize<'de> for WireValue<T>
where
    T::Err: fmt::Display,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(Scalar(PhantomData))
    }
}
