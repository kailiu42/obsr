//! Expression evaluation.

use obsr_buildrecipe::{
    expr::{PerlNum, Value, evaluate},
    version::{VersionMode, rpm},
};
use proptest::prelude::*;

use crate::strategies::expr::{comparison, expression_bytes, version_literal};

proptest! {
    /// E1: evaluation never panics.
    #[test]
    fn evaluate_does_not_panic(input in expression_bytes()) {
        let _ = evaluate(&input);
    }

    /// E2: small integer arithmetic and comparisons agree with `i64`.
    #[test]
    fn integer_expressions_match_i64(
        a in 0_i64..10_000,
        b in 0_i64..10_000,
        c in 0_i64..10_000,
        operator in prop::sample::select(&["+", "-", "*", "<", "<=", "==", "!=", ">", ">="][..]),
    ) {
        let expected = match operator {
            "+" => a + b,
            "-" => a - b,
            "*" => a * b,
            "<" => i64::from(a < b),
            "<=" => i64::from(a <= b),
            "==" => i64::from(a == b),
            "!=" => i64::from(a != b),
            ">" => i64::from(a > b),
            _ => i64::from(a >= b),
        };
        let input = format!("{a} {operator} {b}");
        prop_assert_eq!(evaluate(input.as_bytes()), Ok(Value::Num(PerlNum::Int(expected))));
        let input = format!("{a} + {b} * {c}");
        prop_assert_eq!(evaluate(input.as_bytes()), Ok(Value::Num(PerlNum::Int(a + b * c))));
    }

    /// E3: version literals compare as RPM versions.
    #[test]
    fn version_literals_compare_as_rpm(
        a in version_literal(),
        b in version_literal(),
        operator in comparison(),
    ) {
        let order = rpm(a.as_bytes(), b.as_bytes(), VersionMode::Full);
        let expected = match operator {
            "<" => order.is_lt(),
            "<=" => order.is_le(),
            "==" => order.is_eq(),
            "!=" => order.is_ne(),
            ">" => order.is_gt(),
            _ => order.is_ge(),
        };
        let input = format!("v\"{a}\" {operator} v\"{b}\"");
        prop_assert_eq!(
            evaluate(input.as_bytes()),
            Ok(Value::Num(PerlNum::Int(i64::from(expected))))
        );
    }
}
