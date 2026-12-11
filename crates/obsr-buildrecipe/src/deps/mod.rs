//! Dependency names, version predicates and RPM rich expressions.

mod rich;
#[cfg(kani)]
mod verification;

use std::cmp::Ordering;

pub use rich::{RichDep, parse_rich_dep, shift_rich, testcase_format};

use crate::version::{self, VersionMode};

/// Returns the name preceding a dependency's version predicate.
#[must_use]
pub fn name(input: &[u8]) -> &[u8] {
    split(input).0
}

/// Tests whether a single capability satisfies a dependency.
///
/// Alternatives and rich expressions are resolved separately; the binary type
/// selects the version ordering and unversioned provides rules.
#[must_use]
pub fn matches(provide: &[u8], requirement: &[u8], binarytype: &[u8]) -> bool {
    if provide == requirement {
        return true;
    }
    let (provided_name, provided) = split(provide);
    let (required_name, required) = split(requirement);
    let required_name = if binarytype == b"deb" {
        required_name.strip_suffix(b":any").unwrap_or(required_name)
    } else {
        required_name
    };
    if provided_name != required_name {
        return false;
    }
    let Some(Predicate {
        operator: required_op,
        version: required_version,
    }) = required
    else {
        return true;
    };
    let required_flags = flags(required_op);
    if required_flags == 0 {
        return false;
    }
    let Some(Predicate {
        operator: provided_op,
        version: provided_version,
    }) = provided
    else {
        return binarytype != b"deb";
    };
    let provided_flags = flags(provided_op);
    if provided_flags == 0 {
        return false;
    }

    const EQUAL: u8 = 2;
    const DIRECTIONS: u8 = 5;
    if provided_flags & required_flags & DIRECTIONS != 0 {
        return true;
    }
    if provided_version == required_version {
        return provided_flags & required_flags & EQUAL != 0;
    }
    let mut accepted = if required_flags == EQUAL {
        provided_flags
    } else {
        required_flags ^ DIRECTIONS
    };
    if provided_flags & EQUAL == 0 {
        accepted &= DIRECTIONS;
    }
    let compared = match binarytype {
        b"deb" => version::deb(provided_version, required_version),
        b"apk" => version::apk(provided_version, required_version),
        _ => version::rpm(provided_version, required_version, VersionMode::Dependency),
    };
    accepted
        & match compared {
            Ordering::Less => 1,
            Ordering::Equal => 2,
            Ordering::Greater => 4,
        }
        != 0
}

struct Predicate<'input> {
    operator: &'input [u8],
    version: &'input [u8],
}

fn split(input: &[u8]) -> (&[u8], Option<Predicate<'_>>) {
    let Some(pos) = input.iter().position(is_relation) else {
        return (input, None);
    };
    let (name, predicate) = input.split_at(pos);
    let end = if predicate.get(1).is_some_and(is_relation) {
        2
    } else {
        1
    };
    let (operator, version) = predicate.split_at(end);
    (
        trim_end(name),
        Some(Predicate {
            operator,
            version: trim_start(version),
        }),
    )
}

fn is_relation(b: &u8) -> bool {
    matches!(b, b'<' | b'=' | b'>')
}

fn flags(op: &[u8]) -> u8 {
    match op {
        b">" => 1,
        b"=" | b"==" => 2,
        b">=" => 3,
        b"<" => 4,
        b"<=" => 6,
        _ => 0,
    }
}

fn whitespace(b: &u8) -> bool {
    crate::perl::is_space(*b)
}

fn trim_start(text: &[u8]) -> &[u8] {
    &text[text
        .iter()
        .position(|b| !whitespace(b))
        .unwrap_or(text.len())..]
}

fn trim_end(text: &[u8]) -> &[u8] {
    text.iter()
        .rposition(|b| !whitespace(b))
        .map_or(b"", |end| &text[..=end])
}
