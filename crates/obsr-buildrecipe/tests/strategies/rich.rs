//! RPM rich dependencies and two renderers that `parse_rich_dep` must invert.

use bstr::BString;
use obsr_buildrecipe::deps::RichDep;
use proptest::prelude::*;

/// A capability atom in the normalized form `parse_rich_dep` produces.
pub fn atom() -> impl Strategy<Value = RichDep> {
    (
        "[a-z][a-z0-9_.+-]{0,6}",
        prop::option::of((
            prop::sample::select(&["<", "<=", "=", ">=", ">"][..]),
            "[0-9][0-9a-z.:~^+-]{0,5}",
        )),
    )
        .prop_map(|(name, version)| {
            let mut text = name;
            if let Some((operator, version)) = version {
                text = format!("{text} {operator} {version}");
            }
            RichDep::Atom(BString::from(text))
        })
}

/// A rich dependency tree of bounded depth.
pub fn rich_dep() -> impl Strategy<Value = RichDep> {
    atom().prop_recursive(4, 24, 3, |inner| {
        let pair = (inner.clone(), inner.clone());
        let branch = (inner.clone(), inner.clone(), prop::option::of(inner));
        prop_oneof![
            pair.clone()
                .prop_map(|(a, b)| RichDep::And(Box::new(a), Box::new(b))),
            pair.clone()
                .prop_map(|(a, b)| RichDep::Or(Box::new(a), Box::new(b))),
            pair.clone()
                .prop_map(|(a, b)| RichDep::With(Box::new(a), Box::new(b))),
            pair.prop_map(|(a, b)| RichDep::Without(Box::new(a), Box::new(b))),
            branch
                .clone()
                .prop_map(|(then, condition, otherwise)| RichDep::If {
                    then: Box::new(then),
                    condition: Box::new(condition),
                    otherwise: otherwise.map(Box::new),
                }),
            branch.prop_map(|(then, condition, otherwise)| RichDep::Unless {
                then: Box::new(then),
                condition: Box::new(condition),
                otherwise: otherwise.map(Box::new),
            }),
        ]
    })
}

enum Shape<'a> {
    Atom(&'a [u8]),
    Binary(&'static str, &'a RichDep, &'a RichDep, Option<&'a RichDep>),
}

fn shape(dep: &RichDep) -> Shape<'_> {
    match dep {
        RichDep::Atom(atom) => Shape::Atom(atom),
        RichDep::And(a, b) => Shape::Binary("and", a, b, None),
        RichDep::Or(a, b) => Shape::Binary("or", a, b, None),
        RichDep::With(a, b) => Shape::Binary("with", a, b, None),
        RichDep::Without(a, b) => Shape::Binary("without", a, b, None),
        RichDep::If {
            then,
            condition,
            otherwise,
        } => Shape::Binary("if", then, condition, otherwise.as_deref()),
        RichDep::Unless {
            then,
            condition,
            otherwise,
        } => Shape::Binary("unless", then, condition, otherwise.as_deref()),
        _ => unreachable!("strategies only build known variants"),
    }
}

/// Renders every operand except atoms in its own parentheses.
pub fn render_parenthesized(dep: &RichDep) -> Vec<u8> {
    fn operand(dep: &RichDep, out: &mut Vec<u8>) {
        match shape(dep) {
            Shape::Atom(atom) => out.extend_from_slice(atom),
            Shape::Binary(..) => group(dep, out),
        }
    }
    fn group(dep: &RichDep, out: &mut Vec<u8>) {
        out.push(b'(');
        match shape(dep) {
            Shape::Atom(atom) => out.extend_from_slice(atom),
            Shape::Binary(op, left, right, otherwise) => {
                operand(left, out);
                out.extend_from_slice(format!(" {op} ").as_bytes());
                operand(right, out);
                if let Some(otherwise) = otherwise {
                    out.extend_from_slice(b" else ");
                    operand(otherwise, out);
                }
            }
        }
        out.push(b')');
    }
    let mut out = Vec::new();
    group(dep, &mut out);
    out
}

/// Renders with the fewest parentheses, chaining `and`, `or` and `with`.
pub fn render_chained(dep: &RichDep) -> Vec<u8> {
    fn render(dep: &RichDep, parens: bool, out: &mut Vec<u8>) {
        let Shape::Binary(op, left, right, otherwise) = shape(dep) else {
            if let Shape::Atom(atom) = shape(dep) {
                out.extend_from_slice(atom);
            }
            return;
        };
        if parens {
            out.push(b'(');
        }
        render(left, true, out);
        out.extend_from_slice(format!(" {op} ").as_bytes());
        let chained = matches!(
            (dep, right),
            (RichDep::And(..), RichDep::And(..))
                | (RichDep::Or(..), RichDep::Or(..))
                | (RichDep::With(..), RichDep::With(..))
        );
        render(right, !chained, out);
        if let Some(otherwise) = otherwise {
            out.extend_from_slice(b" else ");
            render(otherwise, true, out);
        }
        if parens {
            out.push(b')');
        }
    }
    let mut out = Vec::new();
    if matches!(dep, RichDep::Atom(_)) {
        out.push(b'(');
        render(dep, false, &mut out);
        out.push(b')');
    } else {
        render(dep, true, &mut out);
    }
    out
}

const RICH_BYTES: &[u8] = b"ab1 ()<=>.:-andorifwithoutunlesselse,";

/// One line of dependency text for `parse_rich_dep` and `testcase_format`:
/// a rendered tree, a raw byte mix, or an obs-build pseudo dependency.
///
/// The text never contains an LF.
pub fn rich_text() -> impl Strategy<Value = Vec<u8>> {
    let word = "[a-z][a-z0-9]{0,3}";
    prop_oneof![
        3 => rich_dep().prop_map(|dep| render_parenthesized(&dep)),
        3 => rich_dep().prop_map(|dep| render_chained(&dep)),
        2 => super::bytes_from(RICH_BYTES, 24),
        1 => prop::collection::vec(prop_oneof![word.prop_map(|w| w), Just(String::new()), Just("pattern".to_owned())], 0..4)
            .prop_map(|parts| format!("packageand({})", parts.join(":")).into_bytes()),
        1 => (word, any::<bool>()).prop_map(|(name, close)| {
            format!("otherproviders({name}{}", if close { ")" } else { "" }).into_bytes()
        }),
    ]
    .prop_map(|mut text| {
        text.retain(|&b| b != b'\n');
        text
    })
}
