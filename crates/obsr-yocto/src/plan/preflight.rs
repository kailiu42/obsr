//! Walk JSON without constructing a value tree. Only active object's keys
//! are retained to check duplicates; values are discarded before DTO decoding.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use super::{PlanError, PlanLimits};

pub(super) fn check(bytes: &[u8], limits: &PlanLimits) -> Result<(), PlanError> {
    if bytes.len() > limits.max_bytes {
        return Err(PlanError::ByteLimit);
    }
    let mut state = State {
        limits,
        edges_left: limits.max_edges,
        rejection: None,
    };
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let result = Value {
        state: &mut state,
        position: Position::Root,
    }
    .deserialize(&mut json)
    .and_then(|()| json.end());
    result.map_err(|_| state.rejection.unwrap_or(PlanError::InvalidJson))
}

struct State<'a> {
    limits: &'a PlanLimits,
    edges_left: usize,
    rejection: Option<PlanError>,
}

impl State<'_> {
    fn reject<E: de::Error>(&mut self, rejection: PlanError) -> E {
        self.rejection = Some(rejection);
        E::custom(rejection)
    }

    fn check_string<E: de::Error>(&mut self, value: &str) -> Result<(), E> {
        if value.len() > self.limits.max_string_bytes {
            Err(self.reject(PlanError::StringLimit))
        } else {
            Ok(())
        }
    }
}

fn take_entry(remaining: &mut usize) -> bool {
    if let Some(left) = remaining.checked_sub(1) {
        *remaining = left;
        true
    } else {
        false
    }
}

#[derive(Clone, Copy)]
enum Position {
    Root,
    Units,
    Unit,
    Dependencies,
    Other,
}

impl Position {
    fn field(self, key: &str) -> Self {
        match (self, key) {
            (Self::Root, "units") => Self::Units,
            (Self::Unit, "dependencies") => Self::Dependencies,
            _ => Self::Other,
        }
    }
}

struct Value<'a, 'limits> {
    state: &'a mut State<'limits>,
    position: Position,
}

impl<'de> DeserializeSeed<'de> for Value<'_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        // Struct visitors may accept positional arrays. Insist on the wire
        // objects at the locations used to identify units and their edges.
        match self.position {
            Position::Root | Position::Unit => deserializer.deserialize_map(self),
            Position::Units | Position::Dependencies => deserializer.deserialize_seq(self),
            Position::Other => deserializer.deserialize_any(self),
        }
    }
}

impl<'de> Visitor<'de> for Value<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value in the plan schema")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.state.check_string(value)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut array: A) -> Result<(), A::Error> {
        let mut entries_left = self.state.limits.max_collection_entries;
        let mut units_left = self.state.limits.max_units;
        while array
            .next_element_seed(Entry {
                state: self.state,
                position: self.position,
                entries_left: &mut entries_left,
                units_left: &mut units_left,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<(), A::Error> {
        let mut entries_left = self.state.limits.max_collection_entries;
        let mut keys = BTreeSet::new();
        while let Some(key) = object.next_key_seed(Key {
            state: self.state,
            entries_left: &mut entries_left,
        })? {
            let position = self.position.field(&key);
            if !keys.insert(key) {
                return Err(self.state.reject(PlanError::DuplicateKey));
            }
            object.next_value_seed(Value {
                state: self.state,
                position,
            })?;
        }
        Ok(())
    }
}

struct Entry<'a, 'limits> {
    state: &'a mut State<'limits>,
    position: Position,
    entries_left: &'a mut usize,
    units_left: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for Entry<'_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if !take_entry(self.entries_left) {
            return Err(self.state.reject(PlanError::CollectionLimit));
        }
        let position = match self.position {
            Position::Units => {
                if !take_entry(self.units_left) {
                    return Err(self.state.reject(PlanError::UnitLimit));
                }
                Position::Unit
            }
            Position::Dependencies => {
                if !take_entry(&mut self.state.edges_left) {
                    return Err(self.state.reject(PlanError::EdgeLimit));
                }
                Position::Other
            }
            _ => Position::Other,
        };
        Value {
            state: self.state,
            position,
        }
        .deserialize(deserializer)
    }
}

struct Key<'a, 'limits> {
    state: &'a mut State<'limits>,
    entries_left: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for Key<'_, '_> {
    type Value = Cow<'de, str>;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        if !take_entry(self.entries_left) {
            return Err(self.state.reject(PlanError::CollectionLimit));
        }
        deserializer.deserialize_str(KeyString(self.state))
    }
}

struct KeyString<'a, 'limits>(&'a mut State<'limits>);

impl<'de> Visitor<'de> for KeyString<'_, '_> {
    type Value = Cow<'de, str>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object key")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.0.check_string(value)?;
        Ok(Cow::Owned(value.to_owned()))
    }

    fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
        self.0.check_string(value)?;
        Ok(Cow::Borrowed(value))
    }
}

#[cfg(kani)]
#[kani::proof]
fn entry_budget_is_exact_at_every_counter_value() {
    let limit: usize = kani::any();
    let mut remaining = limit;
    let first = take_entry(&mut remaining);
    let second = take_entry(&mut remaining);
    assert_eq!(first, limit >= 1);
    assert_eq!(second, limit >= 2);
    assert_eq!(remaining, limit.saturating_sub(2));
}
