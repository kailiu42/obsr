use proptest::prelude::*;

use super::tails;

const LIMIT: u64 = i64::MAX as u64;

#[test]
fn empty_and_isolated() {
    assert!(tails(&[], &[]).is_empty());
    assert_eq!(tails(&[0, 13, u64::MAX], &[]), [0, 13, LIMIT]);
}

#[test]
fn self_loop_does_not_repeat_cost() {
    assert_eq!(tails(&[2, 3], &[(0, 0), (0, 1), (1, 1)]), [5, 3]);
}

#[test]
fn long_chain_does_not_need_the_call_stack() {
    const LEN: u32 = 100_000;
    let edges: Vec<_> = (1..LEN).map(|node| (node - 1, node)).collect();
    let actual = tails(&vec![1; LEN as usize], &edges);
    assert!(actual.into_iter().eq((1..=u64::from(LEN)).rev()));
}

#[test]
fn diamond_takes_the_longer_branch() {
    let edges = [(0, 1), (0, 2), (0, 2), (1, 3), (2, 3)];
    assert_eq!(tails(&[2, 3, 5, 7, 11], &edges), [14, 10, 12, 7, 11]);
}

#[test]
fn cycle_members_share_sum_and_longest_exit() {
    let edges = [
        (0, 1),
        (1, 2),
        (2, 1),
        (1, 3),
        (3, 2),
        (1, 4),
        (2, 5),
        (5, 6),
    ];
    assert_eq!(
        tails(&[2, 3, 5, 7, 11, 13, 17], &edges),
        [47, 45, 45, 45, 11, 30, 17]
    );
}

type Edge = (u32, u32);

fn graph<T: Strategy + Clone>(cost: T) -> impl Strategy<Value = (Vec<T::Value>, Vec<Edge>)> {
    (1_u32..8).prop_flat_map(move |n| {
        (
            prop::collection::vec(cost.clone(), n as usize),
            prop::collection::vec((0..n, 0..n), 0..(2 * n * n) as usize),
        )
    })
}

fn closure_oracle(seconds: &[u64], edges: &[Edge]) -> Vec<u64> {
    let n = seconds.len();
    let mut reachable: Vec<_> = (0..n).map(|vertex| 1_u8 << vertex).collect();
    for &(from, to) in edges {
        reachable[from as usize] |= 1 << to;
    }
    for via in 0..n {
        let onward = reachable[via];
        for row in &mut reachable {
            if *row & (1 << via) != 0 {
                *row |= onward;
            }
        }
    }
    let reaches = |from: usize, to: usize| reachable[from] & (1 << to) != 0;

    let representative: Vec<_> = (0..n)
        .map(|from| {
            (0..=from)
                .find(|&to| reaches(from, to) && reaches(to, from))
                .expect("every vertex reaches itself")
        })
        .collect();
    let mut weight = vec![0_u128; n];
    for (&component, &seconds) in representative.iter().zip(seconds) {
        weight[component] += u128::from(seconds);
    }

    // Repeated relaxation computes the exact maximum without relying on the
    // traversal order. A path in the condensed graph has at most n-1 edges.
    let mut best = weight.clone();
    for _ in 1..n {
        for &(from, to) in edges {
            let (from, to) = (representative[from as usize], representative[to as usize]);
            if from != to {
                best[from] = best[from].max(weight[from] + best[to]);
            }
        }
    }
    representative
        .into_iter()
        .map(|component| best[component].min(u128::from(LIMIT)) as u64)
        .collect()
}

proptest! {
    #[test]
    fn matches_closure_and_is_invariant_under_relabeling(
        (seconds, edges) in graph(0_u64..32),
        ranks in any::<[u32; 8]>(),
    ) {
        let actual = tails(&seconds, &edges);
        prop_assert_eq!(&actual, &closure_oracle(&seconds, &edges));

        let mut old_by_new: Vec<_> = (0..seconds.len()).collect();
        old_by_new.sort_unstable_by_key(|&old| (ranks[old], old));
        let mut new_by_old = vec![0; seconds.len()];
        for (new, &old) in old_by_new.iter().enumerate() {
            new_by_old[old] = new as u32;
        }
        let relabeled_seconds: Vec<_> = old_by_new.iter().map(|&old| seconds[old]).collect();
        let relabeled_edges: Vec<_> = edges.iter().rev().map(|&(from, to)| {
            (new_by_old[from as usize], new_by_old[to as usize])
        }).collect();
        let expected: Vec<_> = old_by_new.iter().map(|&old| actual[old]).collect();
        prop_assert_eq!(tails(&relabeled_seconds, &relabeled_edges), expected);
    }

    #[test]
    fn saturates_arbitrary_costs(
        (seconds, edges) in graph(prop_oneof![any::<u64>(), (LIMIT - 8)..=LIMIT, 0_u64..8]),
    ) {
        prop_assert_eq!(tails(&seconds, &edges), closure_oracle(&seconds, &edges));
    }

    #[test]
    fn additional_dependency_or_build_time_cannot_lower_tails(
        (mut seconds, mut edges) in graph(0_u64..32),
        source in 0_u32..8,
        target in 0_u32..8,
        added in 1_u64..32,
    ) {
        let n = seconds.len() as u32;
        let original = tails(&seconds, &edges);
        seconds[(source % n) as usize] += added;
        let increased = tails(&seconds, &edges);
        prop_assert!(original.iter().zip(&increased).all(|(before, after)| before <= after));

        edges.push((source % n, target % n));
        let extended = tails(&seconds, &edges);
        prop_assert!(increased.iter().zip(&extended).all(|(before, after)| before <= after));
    }
}
