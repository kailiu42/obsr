use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::env;

use crate::error::{ConfigError, ConfigSource};
use crate::tree::{Node, Origin, Value};

const PREFIX: &str = "OBSR__";

pub(crate) fn process_vars() -> Result<Vec<(String, String)>, ConfigError> {
    env::vars_os()
        .filter(|(name, _)| name.as_encoded_bytes().starts_with(PREFIX.as_bytes()))
        .map(|(name, value)| {
            let name = name.into_string().map_err(|name| {
                problem(
                    &name.to_string_lossy(),
                    "environment variable name is not valid UTF-8",
                )
            })?;
            let value = value
                .into_string()
                .map_err(|_| problem(&name, "environment variable value is not valid UTF-8"))?;
            Ok((name, value))
        })
        .collect()
}

pub(crate) fn build(vars: &[(String, String)]) -> Result<Option<Node<'_>>, ConfigError> {
    let mut fields: BTreeMap<String, Node<'_>> = BTreeMap::new();
    let mut origin = None;
    for (name, value) in vars {
        let Some(suffix) = name.strip_prefix(PREFIX) else {
            continue;
        };
        let mut path = suffix.split("__").peekable();
        if !path.clone().all(valid_segment) {
            return Err(problem(
                name,
                "environment path segments must be nonempty ASCII letters, digits or underscores",
            ));
        }
        let current = Origin::Env(name);
        origin.get_or_insert(current);
        let mut parent = &mut fields;
        while let Some(key) = path.next() {
            let entry = parent.entry(key.to_ascii_lowercase());
            if path.peek().is_none() {
                match entry {
                    Entry::Vacant(entry) => {
                        entry.insert(Node::new(current, Value::Env(value)));
                    }
                    Entry::Occupied(entry) => {
                        let reason = if matches!(entry.get().value, Value::Env(_)) {
                            "duplicate environment assignment to the same configuration path"
                        } else {
                            "cannot set a configuration path and one of its child paths"
                        };
                        return Err(problem(name, reason));
                    }
                }
                break;
            }
            let node = entry.or_insert_with(|| Node::new(current, Value::Map(BTreeMap::new())));
            let Value::Map(children) = &mut node.value else {
                return Err(problem(
                    name,
                    "cannot set a configuration path and one of its child paths",
                ));
            };
            parent = children;
        }
    }
    Ok(origin.map(|origin| Node::new(origin, Value::Map(fields))))
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub(crate) fn path_from_name(name: &str) -> String {
    let suffix = name.strip_prefix(PREFIX).unwrap_or(name);
    if suffix.is_empty() {
        return ".".to_owned();
    }
    suffix.replace("__", ".").to_ascii_lowercase()
}

fn problem(name: &str, reason: &'static str) -> ConfigError {
    ConfigError::single(
        path_from_name(name),
        ConfigSource::Env(name.to_owned()),
        reason,
    )
}
