//! Macro expansion determinism.

use bstr::BString;
use obsr_buildrecipe::macros::MacroTable;
use proptest::prelude::*;

use crate::strategies::macros::{define_line, definitions, probe_line};

fn expand_all(definitions: &[BString], lines: &[String]) -> Vec<Result<BString, String>> {
    let mut table = MacroTable::from_definitions(definitions);
    lines
        .iter()
        .map(|line| {
            table
                .expand_line(line.as_bytes())
                .map_err(|error| error.to_string())
        })
        .collect()
}

proptest! {
    /// M1: expansion is deterministic and independent of definition order.
    #[test]
    fn expansion_is_deterministic(
        (defs, shuffled) in definitions().prop_flat_map(|defs| {
            let shuffled = Just(defs.clone()).prop_shuffle();
            (Just(defs), shuffled)
        }),
    ) {
        let lines = |defs: &[(String, String)]| -> Vec<BString> {
            defs.iter().map(|(name, body)| BString::from(define_line(name, body))).collect()
        };
        let names: Vec<&str> = defs.iter().map(|(name, _)| name.as_str()).collect();
        let document = vec![
            probe_line(&names),
            format!("%define extra {}", probe_line(&names)),
            "%{extra}".to_owned(),
        ];
        let first = expand_all(&lines(&defs), &document);
        prop_assert_eq!(&first, &expand_all(&lines(&defs), &document));
        prop_assert_eq!(&first, &expand_all(&lines(&shuffled), &document));
    }
}
