//! Test vectors adapted from obs-build `t/expression.t`, tag 20261204,
//! commit a1d70618b41ab5bc2f31985ae20d9af106060745 (GPL-2.0-only OR GPL-3.0-only).

use obsr_buildrecipe::expr::{ExprError, Value, evaluate};

fn check(cases: &[(&str, &str)]) {
    for (input, expected) in cases {
        let actual = evaluate(input.as_bytes()).unwrap_or_else(|error| panic!("{input}: {error}"));
        if let Some(string) = expected.strip_prefix('"') {
            assert!(
                matches!(actual, Value::Str(ref s) if s.as_slice() == string.as_bytes()),
                "{input}: {actual:?}"
            );
        } else {
            assert!(
                matches!(actual, Value::Num(n) if n.to_string() == *expected),
                "{input}: {actual:?}"
            );
        }
    }
}

#[test]
fn upstream_operators_and_precedence() {
    check(&[
        ("4*1024", "4096"),
        ("5 < 1", "0"),
        ("(4 + 5) * 2 == 18", "1"),
        ("1 - 1 - 1", "-1"),
        ("1 + 2 * 3", "7"),
        ("2 * -2", "-4"),
        ("7 == 1 + 2 * 3", "1"),
        (r#""foo" + "bar""#, r#""foobar"#),
    ]);
}

#[test]
fn upstream_operand_truthiness() {
    check(&[
        ("5 || 0", "5"),
        ("5 && 0", "0"),
        (r#"! """#, "1"),
        (r#"! "foo""#, "0"),
        ("0 || 3", "3"),
        ("2 || 3", "2"),
        ("0 || 0", "0"),
        ("2 || 0", "2"),
        (r#""" || "foo""#, r#""foo"#),
        (r#""bar" || "foo""#, r#""bar"#),
        ("0 && 3", "0"),
        ("2 && 3", "3"),
        ("0 && 0", "0"),
        ("2 && 0", "0"),
        (r#""" && "foo""#, "\""),
        (r#""bar" && "foo""#, r#""foo"#),
        ("1 || 2 && 0", "0"),
    ]);
}

#[test]
fn upstream_ternary() {
    check(&[
        ("0 ? 2 : 3", "3"),
        ("1 ? 2 : 3", "2"),
        ("0 ? 0 ? 3 : 4 : 0 ? 6 : 7", "7"),
        ("0 ? 0 ? 3 : 4 : 5 ? 6 : 7", "6"),
        ("0 ? 2 ? 3 : 4 : 0 ? 6 : 7", "7"),
        ("0 ? 2 ? 3 : 4 : 5 ? 6 : 7", "6"),
        ("1 ? 0 ? 3 : 4 : 0 ? 6 : 7", "4"),
        ("1 ? 0 ? 3 : 4 : 5 ? 6 : 7", "4"),
        ("1 ? 2 ? 3 : 4 : 0 ? 6 : 7", "3"),
        ("1 ? 2 ? 3 : 4 : 5 ? 6 : 7", "3"),
        ("5 || 2 ? 3 : 4", "3"),
    ]);
}

#[test]
fn upstream_versions() {
    check(&[
        (r#"v"1.2" > v"1""#, "1"),
        (r#"v"1.2" < v"1""#, "0"),
        (r#"v"1.2" > v"1.2""#, "0"),
        (r#"v"1.2" < v"1.2""#, "0"),
        (r#"v"1.2" >= v"1.2""#, "1"),
        (r#"v"1.2" <= v"1.2""#, "1"),
        (r#"v"1.2" == v"1.2""#, "1"),
        (r#"v"1.2" != v"1.2""#, "0"),
        (r#"v"1.2" != v"1""#, "1"),
    ]);
}

#[test]
fn division_promotion_and_string_functions() {
    check(&[
        ("7 / 2", "3.5"),
        ("8 / 4 / 2", "4"),
        ("1000000000000000 / 1", "1e+15"),
        ("9223372036854775807 + 1", "9.22337203685478e+18"),
        (
            r#"lua:string.sub(lua:string.upper("abcdef"), 2, -2)"#,
            r#""BCDE"#,
        ),
        (r#"lua:string.gsub("a1b2", "%d", "x", 1)"#, r#""axb2"#),
    ]);
    assert_eq!(evaluate(b"1 / 0"), Err(ExprError::DivideByZero));
    assert_eq!(evaluate(&[b'!'; 512]), Err(ExprError::Limit));
    let value = evaluate(b"\"\xe9\" + \"x\"").expect("byte strings are not decoded");
    assert_eq!(value.into_bytes().as_slice(), b"\xe9x");
}
