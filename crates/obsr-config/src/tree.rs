use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::path::Path;

use serde::de::value::{MapDeserializer, SeqDeserializer};
use serde::de::{self, IntoDeserializer, Visitor};
use serde_json::Number;
use serde_path_to_error::{Path as SerdePath, Segment};

use crate::env;
use crate::error::{ConfigError, ConfigSource};
use crate::loader::{self, SecretFiles};
use crate::secret;

#[derive(Clone, Copy)]
pub(crate) enum Origin<'src> {
    Default,
    File(&'src Path),
    Env(&'src str),
    EnvFlow(&'src str),
}

impl Origin<'_> {
    fn is_env(self) -> bool {
        matches!(self, Self::Env(_) | Self::EnvFlow(_))
    }

    pub(crate) fn source(self) -> ConfigSource {
        match self {
            Self::Default => ConfigSource::Default,
            Self::File(path) => ConfigSource::File {
                path: path.to_owned(),
                line: None,
                column: None,
            },
            Self::Env(name) | Self::EnvFlow(name) => ConfigSource::Env(name.to_owned()),
        }
    }
}

pub(crate) enum Value<'src> {
    Null,
    Bool(bool),
    Number(Number),
    Text(String),
    Seq(Vec<Node<'src>>),
    Map(Fields<'src>),
    // A whole assignment is kept raw until Serde requests a specific type.
    Env(&'src str),
}

type Fields<'src> = BTreeMap<String, Node<'src>>;

#[derive(Clone, Copy)]
enum SecretInput {
    File,
    Direct,
}

pub(crate) struct Node<'src> {
    pub(crate) origin: Origin<'src>,
    pub(crate) value: Value<'src>,
    // Do not merge mappings until Serde distinguishes a struct (merge) from a
    // user-keyed map (replace). Keeping layers separate also preserves aliases.
    lower: Option<Box<Node<'src>>>,
    secret: Option<SecretInput>,
    visible_key: bool,
}

impl<'src> Node<'src> {
    pub(crate) fn new(origin: Origin<'src>, value: Value<'src>) -> Self {
        Self {
            origin,
            value,
            lower: None,
            secret: None,
            visible_key: !matches!(origin, Origin::EnvFlow(_)),
        }
    }

    pub(crate) fn from_json(origin: Origin<'src>, value: serde_json::Value) -> Self {
        use serde_json::Value as Json;

        let value = match value {
            Json::Null => Value::Null,
            Json::Bool(value) => Value::Bool(value),
            Json::Number(value) => Value::Number(value),
            Json::String(value) => Value::Text(value),
            Json::Array(values) => Value::Seq(
                values
                    .into_iter()
                    .map(|value| Self::from_json(origin, value))
                    .collect(),
            ),
            Json::Object(fields) => Value::Map(
                fields
                    .into_iter()
                    .map(|(key, value)| (key, Self::from_json(origin, value)))
                    .collect(),
            ),
        };
        Self::new(origin, value)
    }

    pub(crate) fn overlay(self, mut higher: Self) -> Self {
        if matches!(higher.value, Value::Map(_) | Value::Env(_)) {
            higher.lower = Some(Box::new(self));
        }
        higher
    }

    pub(crate) fn deserialize<T: de::DeserializeOwned>(
        &mut self,
        secret_files: SecretFiles,
    ) -> Result<T, ConfigError> {
        serde_path_to_error::deserialize(Input {
            node: self,
            secret_files,
        })
        .map_err(|error| self.diagnostic(error.path(), error.inner()))
    }

    fn field(&self, key: &str) -> Option<&Self> {
        match &self.value {
            Value::Map(fields) => fields.get(key).or_else(|| self.lower.as_ref()?.field(key)),
            _ => None,
        }
    }

    fn index(&self, index: usize) -> Option<&Self> {
        match &self.value {
            Value::Seq(items) => items.get(index),
            _ => None,
        }
    }

    pub(crate) fn source_for(&self, path: &str) -> ConfigSource {
        fn lookup<'node, 'src>(
            mut node: &'node Node<'src>,
            path: &str,
        ) -> Option<&'node Node<'src>> {
            for component in path.split('.') {
                let mut parts = component.split('[');
                let key = parts.next()?;
                node = node.field(key).or_else(|| {
                    let direct = node.field(key.strip_suffix("_file")?)?;
                    matches!(direct.secret, Some(SecretInput::Direct)).then_some(direct)
                })?;
                for index in parts {
                    node = node.index(index.strip_suffix(']')?.parse().ok()?)?;
                }
            }
            Some(node)
        }

        match lookup(self, path) {
            Some(node) => node.origin.source(),
            None => ConfigSource::Default,
        }
    }

    fn diagnostic(&self, segments: &SerdePath, error: &DeError) -> ConfigError {
        let mut path = String::new();
        let mut node = self;
        let mut last_key = None;
        for step in segments {
            match step {
                Segment::Map { key } => {
                    let Some(child) = node.field(key) else { break };
                    push_field(
                        &mut path,
                        if child.visible_key { key } else { "<redacted>" },
                    );
                    node = child;
                    last_key = Some(key.as_str());
                }
                Segment::Seq { index } => {
                    let _ = write!(path, "[{index}]");
                    let Some(child) = node.index(*index) else {
                        break;
                    };
                    node = child;
                    last_key = None;
                }
                // An enum selector may be secret text, not a field name.
                Segment::Enum { .. } | Segment::Unknown => break,
            }
        }

        let mut source = node.origin;
        if let Some(field) = error.field.as_ref() {
            match field {
                ErrorField::Missing(key) => {
                    push_field(&mut path, key);
                    source = Origin::Default;
                }
                ErrorField::Declared(key) => {
                    push_field(&mut path, key);
                    if let Some(child) = node.field(key) {
                        source = child.origin;
                    }
                }
                ErrorField::Unknown(key) if last_key != Some(key.as_str()) => {
                    let child = node.field(key);
                    // A key supplied inside flow data can be an arbitrary secret.
                    let visible = child.map_or(!matches!(source, Origin::EnvFlow(_)), |value| {
                        value.visible_key
                    });
                    push_field(&mut path, if visible { key } else { "<redacted>" });
                    if let Some(child) = child {
                        source = child.origin;
                    }
                }
                ErrorField::Unknown(_) => {}
            }
        }
        if matches!(node.value, Value::Map(_))
            && let Origin::Env(name) = source
            && matches!(error.field, None | Some(ErrorField::Unknown(_)))
            && error.source.is_none()
        {
            // A structural override under a scalar, sequence or user-keyed map
            // must diagnose the entire variable path, not just the parent.
            path = env::path_from_name(name);
        }
        ConfigError::single(
            if path.is_empty() {
                ".".to_owned()
            } else {
                path
            },
            error.source.clone().unwrap_or_else(|| source.source()),
            error.reason,
        )
    }

    fn text(&self) -> Result<&str, DeError> {
        match &self.value {
            Value::Text(text) => Ok(text),
            Value::Env(text) => Ok(text),
            _ => Err(DeError::new("expected a string")),
        }
    }

    fn expand_flow(&mut self, opening: char, expected: &'static str) -> Result<(), DeError> {
        if let (Value::Env(raw), Origin::Env(name)) = (&self.value, self.origin) {
            if !raw.trim_start().starts_with(opening) {
                return Err(DeError::new(expected));
            }
            let json = loader::parse_yaml(raw).map_err(|error| DeError::new(error.reason))?;
            self.value = Self::from_json(Origin::EnvFlow(name), json).value;
        }
        Ok(())
    }

    fn prepare_struct(&mut self, fields: &'static [&'static str]) -> Result<(), DeError> {
        self.expand_flow('{', "expected a YAML flow mapping")?;
        let Value::Map(higher) = &mut self.value else {
            return Err(DeError::new("expected a mapping"));
        };
        mark_struct_fields(higher, fields)?;
        if let Some(lower) = self.lower.take() {
            let mut lower_fields = match lower.value {
                Value::Map(fields) => fields,
                Value::Null => return Ok(()),
                _ => return Err(DeError::sourced("expected a mapping", lower.origin)),
            };
            mark_struct_fields(&mut lower_fields, fields)?;
            for key in fields {
                if let Some(alias) = key.strip_suffix("_file")
                    && fields.contains(&alias)
                {
                    if higher.contains_key(alias) {
                        lower_fields.remove(*key);
                    } else if higher.contains_key(*key) {
                        lower_fields.remove(alias);
                    }
                }
            }
            for (key, low) in lower_fields {
                if let Some(high) = higher.remove(&key) {
                    higher.insert(key, low.overlay(high));
                } else {
                    higher.insert(key, low);
                }
            }
        }
        Ok(())
    }
}

fn mark_struct_fields(
    fields: &mut Fields<'_>,
    declared: &'static [&'static str],
) -> Result<(), DeError> {
    for &key in declared {
        let Some(alias) = key
            .strip_suffix("_file")
            .filter(|alias| declared.contains(alias))
        else {
            continue;
        };
        let has_file = fields.contains_key(key);
        if let Some(direct) = fields.get_mut(alias) {
            let origin = direct.origin;
            if has_file {
                return Err(DeError::declared(
                    key,
                    "duplicate field: use either the direct secret or the file",
                    origin,
                ));
            }
            if !origin.is_env() {
                return Err(DeError::declared(
                    alias,
                    "plaintext secrets are not allowed in YAML",
                    origin,
                ));
            }
            direct.secret = Some(SecretInput::Direct);
        }
        if let Some(path) = fields.get_mut(key) {
            path.secret = Some(SecretInput::File);
        }
    }
    for &key in declared {
        if let Some(field) = fields.get_mut(key) {
            field.visible_key = true;
        }
    }
    Ok(())
}

fn push_field(path: &mut String, field: &str) {
    if !path.is_empty() {
        path.push('.');
    }
    path.push_str(field);
}

enum ErrorField {
    Missing(&'static str),
    Declared(&'static str),
    Unknown(String),
}

struct DeError {
    reason: &'static str,
    field: Option<ErrorField>,
    source: Option<ConfigSource>,
}

impl DeError {
    fn new(reason: &'static str) -> Self {
        Self {
            reason,
            field: None,
            source: None,
        }
    }

    fn sourced(reason: &'static str, origin: Origin<'_>) -> Self {
        Self {
            source: Some(origin.source()),
            ..Self::new(reason)
        }
    }

    fn declared(field: &'static str, reason: &'static str, origin: Origin<'_>) -> Self {
        Self {
            field: Some(ErrorField::Declared(field)),
            ..Self::sourced(reason, origin)
        }
    }
}

impl fmt::Debug for DeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for DeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}

impl std::error::Error for DeError {}

impl de::Error for DeError {
    // A visitor's message or expectation can include a rejected value.
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self::new("invalid value")
    }

    fn invalid_type(_: de::Unexpected<'_>, _: &dyn de::Expected) -> Self {
        Self::new("invalid type")
    }

    fn unknown_variant(_: &str, _: &'static [&'static str]) -> Self {
        Self::new("unknown variant")
    }

    fn unknown_field(field: &str, _: &'static [&'static str]) -> Self {
        Self {
            field: Some(ErrorField::Unknown(field.to_owned())),
            ..Self::new("unknown field")
        }
    }

    fn missing_field(field: &'static str) -> Self {
        Self {
            field: Some(ErrorField::Missing(field)),
            ..Self::new("missing required field")
        }
    }

    fn duplicate_field(field: &'static str) -> Self {
        Self {
            field: Some(ErrorField::Declared(field)),
            ..Self::new("duplicate field")
        }
    }
}

struct Input<'node, 'src> {
    node: &'node mut Node<'src>,
    secret_files: SecretFiles,
}

impl<'de> IntoDeserializer<'de, DeError> for Input<'_, '_> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl Input<'_, '_> {
    fn visit_map<'de, V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        let Value::Map(fields) = &mut self.node.value else {
            return Err(DeError::new("expected a mapping"));
        };
        let secret_files = self.secret_files;
        let entries = fields
            .iter_mut()
            .map(|(key, node)| (key.as_str(), Input { node, secret_files }));
        de::Deserializer::deserialize_any(MapDeserializer::new(entries), visitor)
    }

    fn visit_number<'de, V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        if let Value::Number(number) = &self.node.value {
            if let Some(value) = number.as_i64() {
                return visitor.visit_i64(value);
            }
            if let Some(value) = number.as_u64() {
                return visitor.visit_u64(value);
            }
            if let Some(value) = number.as_f64() {
                return visitor.visit_f64(value);
            }
        }
        Err(DeError::new("expected a number"))
    }
}

macro_rules! deserialize_integer {
    ($($method:ident => $kind:ty => $visit:ident),+ $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                match self.node.value {
                    Value::Env(text) => visitor.$visit(
                        text.parse::<$kind>().map_err(|_| DeError::new("expected an in-range decimal integer"))?,
                    ),
                    _ => self.visit_number(visitor),
                }
            }
        )+
    };
}

macro_rules! deserialize_float {
    ($($method:ident => $kind:ty => $visit:ident),+ $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                match self.node.value {
                    Value::Env(text) => {
                        let parsed = text.parse::<$kind>().ok().filter(|value| value.is_finite());
                        visitor.$visit(parsed.ok_or_else(|| DeError::new("expected a finite number"))?)
                    }
                    _ => self.visit_number(visitor),
                }
            }
        )+
    };
}

impl<'de> de::Deserializer<'de> for Input<'_, '_> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match &self.node.value {
            Value::Null => visitor.visit_unit(),
            Value::Bool(value) => visitor.visit_bool(*value),
            Value::Number(_) => self.visit_number(visitor),
            Value::Text(text) => visitor.visit_str(text),
            Value::Env(text) => visitor.visit_str(text),
            Value::Seq(_) => self.deserialize_seq(visitor),
            Value::Map(_) => self.visit_map(visitor),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.node.value {
            Value::Bool(value) => visitor.visit_bool(value),
            Value::Env("true") => visitor.visit_bool(true),
            Value::Env("false") => visitor.visit_bool(false),
            _ => Err(DeError::new("expected true or false")),
        }
    }

    deserialize_integer! {
        deserialize_i8 => i8 => visit_i8,
        deserialize_i16 => i16 => visit_i16,
        deserialize_i32 => i32 => visit_i32,
        deserialize_i64 => i64 => visit_i64,
        deserialize_i128 => i128 => visit_i128,
        deserialize_u8 => u8 => visit_u8,
        deserialize_u16 => u16 => visit_u16,
        deserialize_u32 => u32 => visit_u32,
        deserialize_u64 => u64 => visit_u64,
        deserialize_u128 => u128 => visit_u128,
    }

    deserialize_float! {
        deserialize_f32 => f32 => visit_f32,
        deserialize_f64 => f64 => visit_f64,
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.node.text()?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if matches!(self.node.value, Value::Null) {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let forbidden_mode = match name {
            secret::NEWTYPE_NAME => 0,
            secret::PRIVATE_FILE_NEWTYPE_NAME => 0o007,
            secret::OWNER_ONLY_FILE_NEWTYPE_NAME => 0o077,
            _ => return visitor.visit_newtype_struct(self),
        };

        match self.node.secret {
            Some(SecretInput::File) => {
                let path = self.node.text()?;
                let (value, mode) =
                    secret::read_file(path, self.secret_files).map_err(DeError::new)?;
                if mode.is_some_and(|mode| mode & forbidden_mode != 0) {
                    secret::clear_bytes(&mut value.into_bytes());
                    return Err(DeError::new(if forbidden_mode == 0o077 {
                        "secret file must not grant group or other users permissions"
                    } else {
                        "secret file must not grant permissions to other users"
                    }));
                }
                visitor.visit_newtype_struct(value.into_deserializer())
            }
            Some(SecretInput::Direct) if forbidden_mode != 0 => Err(DeError::new(
                "this secret must be read from a file; direct values are not accepted",
            )),
            Some(SecretInput::Direct) => {
                let value = self.node.text()?;
                if value.is_empty() {
                    return Err(DeError::new("secret value cannot be empty"));
                }
                visitor.visit_newtype_struct(value.into_deserializer())
            }
            None => Err(DeError::new(
                "secret field must declare its file name and environment alias",
            )),
        }
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.node
            .expand_flow('[', "expected a YAML flow sequence")?;
        let Value::Seq(items) = &mut self.node.value else {
            return Err(DeError::new("expected a sequence"));
        };
        let secret_files = self.secret_files;
        let items = items.iter_mut().map(|node| Input { node, secret_files });
        de::Deserializer::deserialize_any(SeqDeserializer::new(items), visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if matches!(self.node.origin, Origin::Env(_)) && matches!(self.node.value, Value::Map(_)) {
            return Err(DeError::new(
                "set map keys in YAML or replace the map with a YAML flow mapping",
            ));
        }
        self.node.expand_flow('{', "expected a YAML flow mapping")?;
        self.node.lower = None;
        self.visit_map(visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.node.prepare_struct(fields)?;
        self.visit_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(self.node.text()?.into_deserializer())
    }

    serde::forward_to_deserialize_any! {
        char bytes byte_buf unit unit_struct identifier ignored_any
    }
}
