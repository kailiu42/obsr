//! Known-difference registry and canonical JSON comparison shared by
//! `recipe-diff` and `recipe-gen-diff`; see `oracle/CANONICAL.md`.
#![allow(dead_code, reason = "each target uses a different subset")]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

/// `known-differences.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Registry {
    pub(crate) difference: Vec<KnownDifference>,
    /// Rules for generated inputs; each rule refers to a `difference`.
    #[serde(default)]
    pub(crate) generated: Vec<GeneratedRule>,
}

/// A difference on one fixed case, with the exact outcomes on both sides.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KnownDifference {
    pub(crate) id: String,
    pub(crate) kind: String,
    pub(crate) selector: Selector,
    pub(crate) reason: String,
    pub(crate) upstream: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Selector {
    pub(crate) case: String,
    pub(crate) field: String,
    /// Only match errors with this exact Rust diagnostic.
    pub(crate) rust_error: Option<String>,
    pub(crate) perl_output: Option<String>,
    pub(crate) perl_packages: Option<Vec<String>>,
    #[serde(default, deserialize_with = "spec_json")]
    perl_spec_json: Option<Value>,
    #[serde(default, deserialize_with = "spec_json")]
    rust_spec_json: Option<Value>,
    #[serde(default, deserialize_with = "spec_json")]
    perl_json: Option<Value>,
    #[serde(default, deserialize_with = "spec_json")]
    rust_json: Option<Value>,
}

fn spec_json<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error> {
    let text = String::deserialize(deserializer)?;
    serde_json::from_str(&text)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

/// Classifies differences on generated inputs.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GeneratedRule {
    pub(crate) id: String,
    pub(crate) kind: String,
    /// JSON Pointer in which `*` matches any one segment.
    pub(crate) field: String,
    pub(crate) status: RuleStatus,
    /// Required for `tracked`: the issue that fixes the defect.
    pub(crate) issue: Option<String>,
    /// The `difference` whose fixture shows this behavior; required for
    /// `intended`.
    pub(crate) see: Option<String>,
    pub(crate) reason: String,
    /// Match a Rust error or a single expansion diagnostic with this exact text.
    pub(crate) rust_error: Option<String>,
    /// Match with a matcher defined in `MATCHERS`.
    pub(crate) matcher: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RuleStatus {
    /// An intentional, documented difference.
    Intended,
    /// A defect with an open issue.
    Tracked,
}

/// One differing field of a document pair.
#[derive(Clone, Debug)]
pub(crate) struct Field<'doc> {
    pub(crate) pointer: &'doc str,
    pub(crate) perl: Option<&'doc Value>,
    pub(crate) rust: Option<&'doc Value>,
    pub(crate) perl_document: &'doc Value,
    pub(crate) rust_document: &'doc Value,
    /// The main input of the case.
    pub(crate) input: &'doc [u8],
}

type Matcher = fn(&Field<'_>) -> bool;

/// Named matchers for differences that an exact Rust error cannot describe.
const MATCHERS: &[(&str, Matcher)] = &[
    ("rich_empty_version", rich_empty_version),
    ("prjconf_inline_if", prjconf_inline_if),
];

impl Registry {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
        let registry: Self = toml::from_str(&text).with_context(|| path.display().to_string())?;
        registry
            .validate()
            .with_context(|| path.display().to_string())?;
        Ok(registry)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        let mut ids = BTreeSet::new();
        for item in &self.difference {
            ensure!(
                ids.insert(&item.id),
                "duplicate known difference {}",
                item.id
            );
            let selector = &item.selector;
            if item.kind == "recipe" {
                ensure!(
                    selector.perl_json.is_some()
                        && selector.rust_json.is_some()
                        && !selector.has_spec_outcomes()
                        && selector.rust_error.is_none()
                        && selector.perl_output.is_none()
                        && selector.perl_packages.is_none(),
                    "known recipe difference {} needs exactly perl_json and rust_json",
                    item.id,
                );
                continue;
            }
            ensure!(
                selector.perl_json.is_none() && selector.rust_json.is_none(),
                "known difference {} uses a recipe selector for a non-recipe case",
                item.id,
            );
            if item.kind == "spec" {
                ensure!(
                    selector.rust_error.is_none()
                        && selector.perl_output.is_none()
                        && selector.perl_packages.is_none(),
                    "known spec difference {} uses a non-spec selector",
                    item.id,
                );
                ensure!(
                    selector.has_spec_outcomes(),
                    "known spec difference {} has no expected outcomes",
                    item.id,
                );
            } else {
                ensure!(
                    !selector.has_spec_outcomes()
                        && selector.rust_error.is_some()
                        && selector.perl_output.is_some() != selector.perl_packages.is_some(),
                    "known difference {} must have exactly one Perl outcome and a Rust error",
                    item.id,
                );
            }
        }
        let fixtures: BTreeSet<_> = self.difference.iter().map(|item| &item.id).collect();
        for rule in &self.generated {
            ensure!(ids.insert(&rule.id), "duplicate rule {}", rule.id);
            match (&rule.see, rule.status) {
                (Some(see), _) => ensure!(
                    fixtures.contains(see),
                    "rule {} refers to unknown difference {see}",
                    rule.id,
                ),
                (None, RuleStatus::Intended) => {
                    bail!("intended rule {} needs a difference to see", rule.id)
                }
                (None, RuleStatus::Tracked) => {}
            }
            ensure!(
                (rule.status == RuleStatus::Tracked) == rule.issue.is_some(),
                "rule {} must have an issue exactly when it is tracked",
                rule.id,
            );
            ensure!(
                rule.field.is_empty() || rule.field.starts_with('/'),
                "rule {} field must be a JSON Pointer",
                rule.id
            );
            match (&rule.rust_error, &rule.matcher) {
                (Some(_), None) => {}
                (None, Some(name)) => ensure!(
                    MATCHERS.iter().any(|(known, _)| known == name),
                    "rule {} uses unknown matcher {name}",
                    rule.id,
                ),
                _ => bail!(
                    "rule {} must have exactly one of rust_error and matcher",
                    rule.id
                ),
            }
        }
        Ok(())
    }

    /// The first generated rule that explains a differing field of `kind`.
    pub(crate) fn classify(&self, kind: &str, field: &Field<'_>) -> Option<&GeneratedRule> {
        self.generated
            .iter()
            .find(|rule| rule.kind == kind && rule.matches(field))
    }
}

impl GeneratedRule {
    fn matches(&self, field: &Field<'_>) -> bool {
        if !pointer_matches(&self.field, field.pointer) {
            return false;
        }
        if let Some(error) = &self.rust_error {
            let value = field.rust.and_then(|rust| {
                rust.get("error").or_else(|| {
                    rust.get("diagnostics").and_then(Value::as_array).and_then(
                        |values| match values.as_slice() {
                            [diagnostic] => Some(diagnostic),
                            _ => None,
                        },
                    )
                })
            });
            return value.and_then(Value::as_str) == Some(error.as_str())
                || canonical_text(value, error);
        }
        self.matcher.as_deref().is_some_and(|name| {
            MATCHERS
                .iter()
                .any(|(known, matcher)| *known == name && matcher(field))
        })
    }
}

/// Matches a JSON Pointer against a pattern in which `*` is any one segment.
pub(crate) fn pointer_matches(pattern: &str, pointer: &str) -> bool {
    let mut pattern = pattern.split('/');
    let mut pointer = pointer.split('/');
    loop {
        match (pattern.next(), pointer.next()) {
            (None, None) => return true,
            (Some(expected), Some(actual)) if expected == "*" || expected == actual => {}
            _ => return false,
        }
    }
}

/// Perl accepts a relational operand with an empty version, Rust rejects it.
///
/// Matches either field of a `rich` entry when Rust has no tree and the Perl
/// tree contains an atom ending in an operator and a space.
fn rich_empty_version(field: &Field<'_>) -> bool {
    let Some(entry) = field.pointer.rsplit_once('/').map(|(parent, _)| parent) else {
        return false;
    };
    let (Some(perl), Some(rust)) = (
        field.perl_document.pointer(entry),
        field.rust_document.pointer(entry),
    ) else {
        return false;
    };
    fn empty_version(tree: &Value) -> bool {
        if let Some(atom) = tree.get("atom") {
            let bytes: Vec<u8> = atom
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect();
            return bytes.ends_with(b" ")
                && bytes.strip_suffix(b" ").is_some_and(|rest| {
                    rest.ends_with(b"<") || rest.ends_with(b"=") || rest.ends_with(b">")
                });
        }
        tree.get("args")
            .and_then(Value::as_array)
            .is_some_and(|args| args.iter().any(empty_version))
    }
    rust.get("tree").is_some_and(Value::is_null) && perl.get("tree").is_some_and(empty_version)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// After `syntax error in expression` for a `%if` that does not start a line,
/// obs-build still parses the rest of the line as a directive and warns about
/// an unknown keyword; Rust drops the line.
///
/// Matches a warning when both sides report that error and the input has
/// such a line.
fn prjconf_inline_if(field: &Field<'_>) -> bool {
    let Some(arch) = field.pointer.split('/').nth(1) else {
        return false;
    };
    let error = format!("/{arch}/config/parse_error");
    let syntax = |document: &Value| {
        document
            .pointer(&error)
            .and_then(Value::as_array)
            .is_some_and(|bytes| {
                let bytes: Vec<u8> = bytes
                    .iter()
                    .filter_map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                    .collect();
                bytes.ends_with(b": syntax error in expression")
            })
    };
    let inline_if = field.input.split(|&b| b == b'\n').any(|line| {
        let start = line
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(line.len());
        line.get(start..)
            .and_then(|rest| rest.get(1..))
            .is_some_and(|rest| contains(rest, b"%if"))
    });
    field.perl.is_some()
        && syntax(field.perl_document)
        && field.perl_document.pointer(&error) == field.rust_document.pointer(&error)
        && inline_if
}

/// Calls `emit` for each differing field of two canonical documents.
///
/// An expansion request, a macro outcome and a byte string are compared as
/// one value; other objects and arrays are compared member by member.
pub(crate) fn compare<'doc>(
    path: &mut String,
    left: Option<&'doc Value>,
    right: Option<&'doc Value>,
    emit: &mut impl FnMut(&str, Option<&'doc Value>, Option<&'doc Value>) -> Result<()>,
) -> Result<()> {
    compare_with(Comparison::Fixed, path, left, right, emit)
}

/// Compares spec output, accepting a warning prefix only when its total matches.
pub(crate) fn compare_spec<'doc>(
    left: &'doc Value,
    right: &'doc Value,
    emit: &mut impl FnMut(&str, Option<&'doc Value>, Option<&'doc Value>) -> Result<()>,
) -> Result<()> {
    compare_with(
        Comparison::Spec,
        &mut String::new(),
        Some(left),
        Some(right),
        emit,
    )
}

/// Compares generated inputs, expanding matching recipe results for triage.
pub(crate) fn compare_generated<'doc>(
    left: &'doc Value,
    right: &'doc Value,
    emit: &mut impl FnMut(&str, Option<&'doc Value>, Option<&'doc Value>) -> Result<()>,
) -> Result<()> {
    compare_with(
        Comparison::Generated,
        &mut String::new(),
        Some(left),
        Some(right),
        emit,
    )
}

#[derive(Clone, Copy)]
enum Comparison {
    Fixed,
    Spec,
    Generated,
}

impl Comparison {
    fn descend(self, path: &str, a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
        if let Self::Generated = self {
            let case_error =
                |object: &Map<String, Value>| object.len() == 1 && object.contains_key("error");
            if path.is_empty() && (case_error(a) || case_error(b)) {
                return false;
            }
            let (a_recipe, b_recipe) = (recipe_outcome(a), recipe_outcome(b));
            if a_recipe || b_recipe {
                return a_recipe
                    && b_recipe
                    && a.get("buildtype") == b.get("buildtype")
                    && a.contains_key("result")
                    && b.contains_key("result");
            }
        }
        !outcome(a) || !outcome(b)
    }
}

fn compare_with<'doc>(
    comparison: Comparison,
    path: &mut String,
    left: Option<&'doc Value>,
    right: Option<&'doc Value>,
    emit: &mut impl FnMut(&str, Option<&'doc Value>, Option<&'doc Value>) -> Result<()>,
) -> Result<()> {
    if left == right {
        return Ok(());
    }
    match (left, right) {
        (Some(Value::Object(a)), Some(Value::Object(b))) if comparison.descend(path, a, b) => {
            let warnings =
                if matches!(comparison, Comparison::Spec) && pointer_matches("/*/*", path) {
                    matching_warning_counts(a, b)
                } else {
                    None
                };
            let fields: BTreeSet<_> = a.keys().chain(b.keys()).collect();
            for field in fields {
                if warnings.is_some() && field == "warnings_suppressed" {
                    continue;
                }
                let start = path.len();
                path.push('/');
                for c in field.chars() {
                    match c {
                        '~' => path.push_str("~0"),
                        '/' => path.push_str("~1"),
                        _ => path.push(c),
                    }
                }
                if let Some((perl, rust)) = warnings
                    && field == "warnings"
                {
                    compare_arrays(path, perl, rust, comparison, emit)?;
                } else {
                    compare_with(comparison, path, a.get(field), b.get(field), emit)?;
                }
                path.truncate(start);
            }
        }
        (Some(Value::Array(a)), Some(Value::Array(b))) if !byte_string(a) || !byte_string(b) => {
            compare_arrays(path, a, b, comparison, emit)?;
        }
        _ => emit(path, left, right)?,
    }
    Ok(())
}

fn compare_arrays<'doc>(
    path: &mut String,
    left: &'doc [Value],
    right: &'doc [Value],
    comparison: Comparison,
    emit: &mut impl FnMut(&str, Option<&'doc Value>, Option<&'doc Value>) -> Result<()>,
) -> Result<()> {
    for index in 0..left.len().max(right.len()) {
        let start = path.len();
        path.push('/');
        path.push_str(&index.to_string());
        compare_with(comparison, path, left.get(index), right.get(index), emit)?;
        path.truncate(start);
    }
    Ok(())
}

fn matching_warning_counts<'doc>(
    perl: &'doc serde_json::Map<String, Value>,
    rust: &'doc serde_json::Map<String, Value>,
) -> Option<(&'doc [Value], &'doc [Value])> {
    if perl.contains_key("warnings_suppressed") {
        return None;
    }
    let suppressed = usize::try_from(rust.get("warnings_suppressed")?.as_u64()?).ok()?;
    let perl = perl.get("warnings")?.as_array()?;
    let rust = rust.get("warnings")?.as_array()?;
    if suppressed == 0 || perl.len().checked_sub(rust.len()) != Some(suppressed) {
        return None;
    }
    Some((&perl[..rust.len()], rust))
}

/// Whether an object is one outcome that is compared as a unit.
pub(crate) fn outcome(object: &Map<String, Value>) -> bool {
    match object.len() {
        1 => ["output", "error", "diagnostics"]
            .iter()
            .any(|&key| object.contains_key(key)),
        2 => {
            (object.contains_key("packages") && object.contains_key("native"))
                || recipe_outcome(object)
        }
        _ => false,
    }
}

fn recipe_outcome(object: &Map<String, Value>) -> bool {
    object.len() == 2
        && object.contains_key("buildtype")
        && ["result", "died", "error"]
            .iter()
            .any(|&key| object.contains_key(key))
}

/// Whether an array is a byte string.
pub(crate) fn byte_string(values: &[Value]) -> bool {
    values.iter().all(|value| {
        value
            .as_u64()
            .is_some_and(|byte| u8::try_from(byte).is_ok())
    })
}

pub(crate) fn display(value: Option<&Value>) -> String {
    value.map_or_else(|| "(absent)".to_owned(), Value::to_string)
}

impl Selector {
    fn has_spec_outcomes(&self) -> bool {
        self.perl_spec_json.is_some() || self.rust_spec_json.is_some()
    }

    pub(crate) fn matches(&self, left: Option<&Value>, right: Option<&Value>) -> bool {
        if self.perl_json.is_some() {
            return left == self.perl_json.as_ref() && right == self.rust_json.as_ref();
        }
        if self.has_spec_outcomes() {
            return left == self.perl_spec_json.as_ref() && right == self.rust_spec_json.as_ref();
        }
        let (Some(left), Some(right), Some(rust_error)) = (left, right, self.rust_error.as_deref())
        else {
            return false;
        };
        let (expected, error) = if let Some(output) = &self.perl_output {
            (
                canonical_text(left.get("output"), output),
                right.get("error"),
            )
        } else if let Some(packages) = &self.perl_packages {
            let installed = left.get("packages").and_then(Value::as_array);
            (
                installed.is_some_and(|names| {
                    names.len() == packages.len()
                        && names
                            .iter()
                            .zip(packages)
                            .all(|(name, text)| canonical_text(Some(name), text))
                        && left
                            .get("native")
                            .and_then(Value::as_array)
                            .is_some_and(Vec::is_empty)
                }),
                right
                    .get("diagnostics")
                    .and_then(Value::as_array)
                    .and_then(|values| match values.as_slice() {
                        [diagnostic] => Some(diagnostic),
                        _ => None,
                    }),
            )
        } else {
            return false;
        };
        expected && canonical_text(error, rust_error)
    }
}

/// Whether a canonical byte string equals `text`.
pub(crate) fn canonical_text(value: Option<&Value>, text: &str) -> bool {
    value.and_then(Value::as_array).is_some_and(|bytes| {
        bytes.len() == text.len()
            && bytes
                .iter()
                .zip(text.bytes())
                .all(|(a, b)| a.as_u64() == Some(u64::from(b)))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Result, Selector, Value, compare_generated, compare_spec};

    #[test]
    fn a_missing_spec_outcome_does_not_match_json_null() {
        let selector: Selector = toml::from_str(
            r#"
case = "example"
field = "/noarch/default/result/summary"
perl_spec_json = '[65]'
"#,
        )
        .expect("valid selector");
        let summary = serde_json::json!([65]);

        assert!(selector.matches(Some(&summary), None));
        assert!(!selector.matches(Some(&summary), Some(&Value::Null)));
    }

    #[test]
    fn spec_truncation_must_keep_the_warning_prefix_and_total() -> anyhow::Result<()> {
        let perl = json!({"noarch": {"default": {
            "result": {"deps": [[65]]}, "warnings": [[66], [67], [68]],
        }}});
        let mut rust = json!({"noarch": {"default": {
            "result": {"deps": [[65]]}, "warnings": [[66]], "warnings_suppressed": 2,
        }}});
        let fields = |rust: &Value| -> anyhow::Result<Vec<String>> {
            let mut fields = Vec::new();
            compare_spec(&perl, rust, &mut |field, _, _| {
                fields.push(field.to_owned());
                Ok(())
            })?;
            Ok(fields)
        };

        assert!(fields(&rust)?.is_empty());

        rust["noarch"]["default"]["warnings"][0] = json!([68]);
        rust["noarch"]["default"]["result"]["deps"][0] = json!([69]);
        assert_eq!(
            fields(&rust)?,
            [
                "/noarch/default/result/deps/0",
                "/noarch/default/warnings/0"
            ]
        );

        rust["noarch"]["default"]["warnings"][0] = json!([66]);
        rust["noarch"]["default"]["result"]["deps"][0] = json!([65]);
        rust["noarch"]["default"]["warnings_suppressed"] = json!(1);
        assert!(
            fields(&rust)?
                .iter()
                .any(|field| field == "/noarch/default/warnings_suppressed")
        );
        Ok(())
    }

    #[test]
    fn generated_recipe_outcomes_with_different_buildtypes_are_atomic() -> Result<()> {
        let perl = json!({"x86_64": {"buildtype": "arch", "result": {"deps": [[97]]}}});
        let rust = json!({"x86_64": {"buildtype": "apk", "result": {"deps": [[98]]}}});
        let mut pointers = Vec::new();
        compare_generated(&perl, &rust, &mut |pointer, _, _| {
            pointers.push(pointer.to_owned());
            Ok(())
        })?;
        assert_eq!(
            pointers,
            ["/x86_64"],
            "different buildtypes must not descend"
        );
        Ok(())
    }

    #[test]
    fn generated_case_error_is_compared_at_the_root() -> Result<()> {
        let perl = json!({"x86_64": {}, "aarch64": {}});
        let rust = json!({"error": "parse limit"});
        let mut pointers = Vec::new();
        compare_generated(&perl, &rust, &mut |pointer, _, _| {
            pointers.push(pointer.to_owned());
            Ok(())
        })?;
        assert_eq!(pointers, [""], "a case error replaces the whole document");
        Ok(())
    }
}
