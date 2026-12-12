//! Differences between two canonical documents, their signatures, and their
//! classification by the `[[generated]]` rules.

use anyhow::Result;
use serde_json::Value;

use crate::oracle_diff::{self, Field, Registry, RuleStatus};

use super::generate::Target;

/// One differing field.
#[derive(Clone, Debug)]
pub(crate) struct Difference {
    pub(crate) pointer: String,
    pub(crate) perl: Option<Value>,
    pub(crate) rust: Option<Value>,
    pub(crate) signature: String,
    /// The rule that explains this field, if any.
    pub(crate) rule: Option<(String, RuleStatus)>,
}

/// How one generated input compares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Same,
    /// Every differing field is explained by rules; the first rule id.
    Known(String, RuleStatus),
    /// The signature of the first unexplained field.
    New(String),
}

/// All differing fields of `perl` and `rust`, in document order.
pub(crate) fn differences(
    registry: &Registry,
    target: Target,
    perl: &Value,
    rust: &Value,
    input: &[u8],
) -> Result<Vec<Difference>> {
    let mut out = Vec::new();
    oracle_diff::compare_generated(perl, rust, &mut |pointer, left, right| {
        let field = Field {
            pointer,
            perl: left,
            rust: right,
            perl_document: perl,
            rust_document: rust,
            input,
        };
        out.push(Difference {
            pointer: pointer.to_owned(),
            perl: left.cloned(),
            rust: right.cloned(),
            signature: signature(target, pointer, left, right),
            rule: registry
                .classify(target.name(), &field)
                .map(|rule| (rule.id.clone(), rule.status)),
        });
        Ok(())
    })?;
    Ok(out)
}

pub(crate) fn verdict(differences: &[Difference]) -> Verdict {
    if let Some(new) = differences.iter().find(|d| d.rule.is_none()) {
        return Verdict::New(new.signature.clone());
    }
    differences
        .iter()
        .find_map(|d| d.rule.clone())
        .map_or(Verdict::Same, |(id, status)| Verdict::Known(id, status))
}

/// `TARGET POINTER PERL/RUST`: the architecture, array indexes and macro probe
/// names in the pointer become `*`, and each side becomes its outcome class.
pub(crate) fn signature(
    target: Target,
    pointer: &str,
    perl: Option<&Value>,
    rust: Option<&Value>,
) -> String {
    let mut pattern = String::new();
    let mut previous = "";
    for (index, segment) in pointer.split('/').skip(1).enumerate() {
        pattern.push('/');
        if index == 0 || previous == "probes" || segment.bytes().all(|b| b.is_ascii_digit()) {
            pattern.push('*');
        } else {
            pattern.push_str(segment);
        }
        previous = segment;
    }
    format!(
        "{} {pattern} {}/{}",
        target.name(),
        class(perl),
        class(rust)
    )
}

fn class(value: Option<&Value>) -> &'static str {
    match value {
        None => "absent",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "bool",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(values)) if oracle_diff::byte_string(values) => "bytes",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(object)) => [
            "output",
            "error",
            "diagnostics",
            "packages",
            "died",
            "result",
            "atom",
            "op",
        ]
        .into_iter()
        .find(|key| object.contains_key(*key))
        .unwrap_or("object"),
    }
}
