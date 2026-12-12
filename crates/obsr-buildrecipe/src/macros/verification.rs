//! Kani harnesses for the macro expansion budget.
//!
//! Proven for all `usize` inputs:
//! - `charge_materialized_bytes` deducts exactly on success; on failure the
//!   request exceeded the balance and the balance drops to zero.
//! - `ExpansionBudget::for_document` saturates and is monotonic in the input
//!   length, and never grants less than the fixed document allowance.
//! - `line_limits` never exceeds either the document budget or the line budget.
//! - `settle` deducts exactly what a line spent and never underflows, given
//!   that the line's remaining allowance does not exceed its starting limits.
//! - `usage_since` reports that same expenditure for a fresh document.
//!
//! Not proven here: that `Expansion` only ever decreases its counters (the
//! precondition of `settle`), and the expander itself, which relies on a
//! `HashMap` macro table (see the document-budget proptest property).

use super::budget::{ExpansionBudget, charge_materialized_bytes};

fn any_budget() -> ExpansionBudget {
    ExpansionBudget {
        steps: kani::any(),
        bytes: kani::any(),
        lua_work: kani::any(),
    }
}

#[kani::proof]
fn charge_materialized_bytes_is_exact_or_exhausts() {
    let (before, bytes): (usize, usize) = kani::any();
    let mut remaining = before;
    match charge_materialized_bytes(&mut remaining, bytes) {
        Ok(()) => assert_eq!(remaining, before - bytes),
        Err(_) => {
            assert!(bytes > before);
            assert_eq!(remaining, 0);
        }
    }
}

#[kani::proof]
fn document_budget_saturates_monotonically() {
    let (small, large): (usize, usize) = kani::any();
    kani::assume(small <= large);
    let (a, b) = (
        ExpansionBudget::for_document(small),
        ExpansionBudget::for_document(large),
    );
    let base = ExpansionBudget::for_document(0);
    assert!(a.steps <= b.steps && a.bytes <= b.bytes && a.lua_work == b.lua_work);
    assert!(base.steps <= a.steps && base.bytes <= a.bytes);
}

#[kani::proof]
fn line_limits_are_within_both_budgets() {
    let budget = any_budget();
    let limits = budget.line_limits();
    let line = ExpansionBudget::for_line();
    assert!(limits.steps <= budget.steps && limits.steps <= line.steps);
    assert!(limits.bytes <= budget.bytes && limits.bytes <= line.bytes);
    assert!(limits.lua_work <= budget.lua_work && limits.lua_work <= line.lua_work);
}

#[kani::proof]
fn usage_since_reports_the_settled_line() {
    let len = kani::any();
    let mut budget = ExpansionBudget::for_document(len);
    let limits = budget.line_limits();
    let remaining = any_budget();
    kani::assume(remaining.steps <= limits.steps);
    kani::assume(remaining.bytes <= limits.bytes);
    kani::assume(remaining.lua_work <= limits.lua_work);
    budget.settle(&limits, &remaining);
    let (steps, bytes, lua) = budget.usage_since(len);
    assert_eq!(steps, limits.steps - remaining.steps);
    assert_eq!(bytes, limits.bytes - remaining.bytes);
    assert_eq!(lua, limits.lua_work - remaining.lua_work);
}

#[kani::proof]
fn settle_deducts_exactly_what_a_line_spent() {
    let mut budget = any_budget();
    let before = ExpansionBudget { ..budget };
    let limits = budget.line_limits();
    let remaining = any_budget();
    kani::assume(remaining.steps <= limits.steps);
    kani::assume(remaining.bytes <= limits.bytes);
    kani::assume(remaining.lua_work <= limits.lua_work);
    budget.settle(&limits, &remaining);
    assert_eq!(
        budget.steps,
        before.steps - (limits.steps - remaining.steps)
    );
    assert_eq!(
        budget.bytes,
        before.bytes - (limits.bytes - remaining.bytes)
    );
    assert_eq!(
        budget.lua_work,
        before.lua_work - (limits.lua_work - remaining.lua_work)
    );
    assert!(budget.steps >= remaining.steps && budget.steps <= before.steps);
}
