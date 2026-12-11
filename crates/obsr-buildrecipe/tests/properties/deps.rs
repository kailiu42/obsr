//! Rich dependency parsing and capability matching.

use std::cmp::Ordering;

use obsr_buildrecipe::{
    deps::{matches, parse_rich_dep, shift_rich, testcase_format},
    version::{self, VersionMode},
};
use proptest::prelude::*;

use crate::strategies::{
    bytes_from,
    rich::{render_chained, render_parenthesized, rich_dep},
    scaled_config,
};

proptest! {
    /// D1: both renderers round-trip through the parser.
    #[test]
    fn rich_dep_round_trips(dep in rich_dep()) {
        let parenthesized = render_parenthesized(&dep);
        prop_assert_eq!(parse_rich_dep(&parenthesized), Some(dep.clone()), "{}", bstr::BStr::new(&parenthesized));
        let chained = render_chained(&dep);
        prop_assert_eq!(parse_rich_dep(&chained), Some(dep), "{}", bstr::BStr::new(&chained));
    }

    /// D2: the rich dependency entry points accept any input without panicking.
    #[test]
    fn rich_dep_parsers_do_not_panic(input in bytes_from(b"()abcdefilnorstuwx <=>,", 256)) {
        let _ = parse_rich_dep(&input);
        let _ = testcase_format(&input);
        let mut words = input.split(|b| b.is_ascii_whitespace()).filter(|w| !w.is_empty());
        while shift_rich(&mut words).is_some() {}
    }
}

proptest! {
    #![proptest_config(scaled_config(4))]

    /// D2: nesting beyond 128 levels is rejected rather than recursing further.
    #[test]
    fn rich_dep_nesting_is_bounded(depth in 1_usize..300) {
        let input = format!("{}a{}", "(".repeat(depth), ")".repeat(depth));
        prop_assert_eq!(parse_rich_dep(input.as_bytes()).is_some(), depth <= 128);
    }
}

fn holds(operator: &str, order: Ordering) -> bool {
    match operator {
        "<" => order.is_lt(),
        "<=" => order.is_le(),
        "=" | "==" => order.is_eq(),
        ">=" => order.is_ge(),
        ">" => order.is_gt(),
        _ => unreachable!("strategy only yields valid operators"),
    }
}

proptest! {
    /// D3: `n = v` satisfies `n OP w` exactly when `v OP w` holds.
    #[test]
    fn exact_provides_match_by_version_order(
        name in "[a-z][a-z0-9]{0,5}",
        provided in "[0-9][0-9a-z.~^+]{0,5}",
        required in "[0-9][0-9a-z.~^+]{0,5}",
        operator in prop::sample::select(&["<", "<=", "=", "==", ">=", ">"][..]),
        binarytype in prop::sample::select(&["rpm", "deb", "apk"][..]),
    ) {
        let provide = format!("{name} = {provided}");
        let requirement = format!("{name} {operator} {required}");
        let order = match binarytype {
            "deb" => version::deb(provided.as_bytes(), required.as_bytes()),
            "apk" => version::apk(provided.as_bytes(), required.as_bytes()),
            _ => version::rpm(provided.as_bytes(), required.as_bytes(), VersionMode::Dependency),
        };
        prop_assert_eq!(
            matches(provide.as_bytes(), requirement.as_bytes(), binarytype.as_bytes()),
            holds(operator, order)
        );
    }
}
