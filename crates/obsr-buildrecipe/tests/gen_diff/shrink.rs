//! proptest's simplify/complicate loop with an external failure predicate.

use anyhow::Result;

use super::generate::{Generated, Tree};

/// Shrinks `tree`, whose current value fails, while `fails` holds.
///
/// Returns the smallest failing value seen and the number of attempts.
pub(crate) fn minimize(
    tree: &mut Tree,
    max_iterations: u32,
    mut fails: impl FnMut(&Generated) -> Result<bool>,
) -> Result<(Generated, u32)> {
    let mut smallest = tree.current();
    let mut iterations = 0;
    if !tree.simplify() {
        return Ok((smallest, iterations));
    }
    while iterations < max_iterations {
        iterations += 1;
        let candidate = tree.current();
        if fails(&candidate)? {
            // Switching prop_oneof branches can increase the rendered size.
            if candidate.len() <= smallest.len() {
                smallest = candidate;
            }
            if !tree.simplify() {
                break;
            }
        } else if !tree.complicate() {
            break;
        }
    }
    Ok((smallest, iterations))
}
