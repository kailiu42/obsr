//! Symbolic comparisons cover wildcards, exact matches and mismatches without
//! requiring Kani to reason about allocation of project/architecture strings.
use super::*;

#[kani::proof]
#[kani::unwind(5)]
fn exact_rules_win_independently_of_declaration_order() {
    let mut rules: [Match; 3] = std::array::from_fn(|_| Match {
        kind: kani::any(),
        repository: kani::any(),
        arch: kani::any(),
        enabled: kani::any(),
    });
    let len = kani::any_where(|&n: &usize| n <= 3);
    let rules = &mut rules[..len];
    let default = kani::any();
    let result = resolve(rules.iter().copied(), default);
    let mut exact = None;
    for r in rules.iter() {
        if r.kind && r.repository == Some(true) && r.arch == Some(true) {
            exact = Some(exact.unwrap_or(true) && r.enabled);
        }
    }
    if let Some(expected) = exact {
        assert_eq!(result, expected);
    }
    if len != 0 {
        let i = kani::any_where(|&i: &usize| i < len);
        let j = kani::any_where(|&j: &usize| j < len);
        rules.swap(i, j);
        assert_eq!(result, resolve(rules.iter().copied(), default));
    } else {
        assert_eq!(result, default);
    }
}
