use super::{Decision, Member, MemberState, decide};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const CLEAN: Member = Member {
        state: MemberState::Unspent,
        runnable: false,
        actual_diff: None,
        seed_gap: false,
    };
    const READY: Member = Member {
        runnable: true,
        ..CLEAN
    };
    const LIVE: Member = Member {
        state: MemberState::InFlight,
        ..CLEAN
    };
    const SPENT: Member = Member {
        state: MemberState::Spent,
        ..CLEAN
    };

    #[test]
    fn bootstrap_can_dispatch_more_members_while_a_peer_is_running() {
        assert_eq!(
            decide(1, 2, &[LIVE, READY, READY]),
            Decision::Dispatch(vec![1, 2])
        );
        let feedback = Member {
            runnable: true,
            actual_diff: Some(true),
            ..SPENT
        };
        assert_eq!(decide(1, 2, &[feedback, LIVE]), Decision::Wait);
        assert_eq!(decide(1, 2, &[feedback, SPENT]), Decision::Advance);
        assert_eq!(decide(1, 1, &[feedback, SPENT]), Decision::Limit);
    }

    #[test]
    fn uses_latest_actual_inputs_but_preserves_forced_rebuilds() {
        let stable_after_build = Member {
            runnable: true,
            actual_diff: Some(false),
            ..SPENT
        };
        let forced = Member {
            runnable: true,
            ..SPENT
        };
        assert_eq!(
            decide(1, 1, &[stable_after_build, CLEAN]),
            Decision::Promote
        );
        assert_eq!(decide(1, 1, &[stable_after_build, forced]), Decision::Limit);
        assert_eq!(
            decide(1, 2, &[stable_after_build, READY]),
            Decision::Dispatch(vec![1])
        );
    }

    #[test]
    fn missing_seeds_and_external_waits_do_not_burn_a_wave_or_promote() {
        let unresolved = Member {
            state: MemberState::Unresolved,
            ..CLEAN
        };
        let external = Member {
            state: MemberState::Blocked,
            actual_diff: Some(true),
            ..CLEAN
        };
        let gap = Member {
            seed_gap: true,
            ..SPENT
        };
        assert_eq!(decide(1, 2, &[SPENT, unresolved]), Decision::Wait);
        assert_eq!(decide(2, 2, &[SPENT, external]), Decision::Wait);
        assert_eq!(decide(2, 2, &[gap, CLEAN]), Decision::Wait);
        assert_eq!(decide(2, 2, &[gap, READY]), Decision::Dispatch(vec![1]));
    }

    #[test]
    fn a_failed_slot_is_not_a_limit_or_a_retry() {
        let failed = Member {
            state: MemberState::Failed,
            ..READY
        };
        assert_eq!(decide(2, 2, &[READY, LIVE, failed]), Decision::Failure);
    }

    fn members() -> impl Strategy<Value = Vec<Member>> {
        let states = prop_oneof![
            Just(MemberState::Unspent),
            Just(MemberState::Spent),
            Just(MemberState::InFlight),
            Just(MemberState::Failed),
            Just(MemberState::Unresolved),
            Just(MemberState::Blocked),
        ];
        let member = (
            states,
            any::<bool>(),
            proptest::option::of(any::<bool>()),
            any::<bool>(),
        )
            .prop_map(|(state, runnable, actual_diff, seed_gap)| Member {
                state,
                runnable,
                actual_diff,
                seed_gap,
            });
        proptest::collection::vec(member, 1..12)
    }

    proptest! {
        #[test]
        fn member_order_changes_only_dispatch_order(
            mut members in members(),
            limit in 1..=16u32,
            position in any::<u32>(),
        ) {
            let wave = position % limit + 1;
            let before = decide(wave, limit, &members);
            members.reverse();
            let after = decide(wave, limit, &members);
            match (before, after) {
                (Decision::Dispatch(before), Decision::Dispatch(mut after)) => {
                    after.reverse();
                    let last = members.len() - 1;
                    prop_assert_eq!(before, after.into_iter().map(|i| last - i).collect::<Vec<_>>());
                }
                (before, after) => prop_assert_eq!(before, after),
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn member() -> Member {
        let state = match kani::any::<u8>() {
            0 => MemberState::Unspent,
            1 => MemberState::Spent,
            2 => MemberState::InFlight,
            3 => MemberState::Failed,
            4 => MemberState::Unresolved,
            5 => MemberState::Blocked,
            _ => {
                kani::assume(false);
                unreachable!()
            }
        };
        Member {
            state,
            runnable: kani::any(),
            actual_diff: if kani::any() { Some(kani::any()) } else { None },
            seed_gap: kani::any(),
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn scc_decision() {
        let limit: u32 = kani::any();
        let wave: u32 = kani::any();
        kani::assume(1 <= wave && wave <= limit && limit <= 16);
        let members = [member(), member()];
        let decision = decide(wave, limit, &members);

        let mut ready_mask = 0_u8;
        let mut feedback = false;
        let mut not_fixed = false;
        let mut pending = false;
        let mut failed = false;
        for (i, m) in members.iter().enumerate() {
            let effective_diff = match m.actual_diff {
                Some(true) => true,
                Some(false) => false,
                None => m.runnable,
            };
            pending |= m.state == MemberState::InFlight;
            failed |= m.state == MemberState::Failed;
            not_fixed |= m.seed_gap
                || effective_diff
                || matches!(m.state, MemberState::Unresolved | MemberState::Blocked);
            feedback |= effective_diff && m.runnable && m.state == MemberState::Spent;
            if effective_diff && m.runnable && m.state == MemberState::Unspent {
                ready_mask |= 1 << i;
            }
        }

        if let Decision::Dispatch(indices) = &decision {
            let mut returned_mask = 0_u8;
            let mut prev = None;
            for &i in indices {
                assert!(i < members.len());
                assert!(prev.is_none_or(|prev| prev < i));
                prev = Some(i);
                returned_mask |= 1 << i;
            }
            assert_eq!(returned_mask, ready_mask);
        }
        assert_eq!(decision == Decision::Failure, failed);
        assert_eq!(
            matches!(decision, Decision::Dispatch(_)),
            !failed && ready_mask != 0
        );
        let at_barrier = !failed && !pending && ready_mask == 0;
        assert_eq!(
            decision == Decision::Advance,
            at_barrier && feedback && wave < limit
        );
        assert_eq!(
            decision == Decision::Limit,
            at_barrier && feedback && wave == limit
        );
        assert_eq!(decision == Decision::Promote, at_barrier && !not_fixed);
        assert_eq!(
            decision == Decision::Wait,
            !failed && ready_mask == 0 && (pending || (!feedback && not_fixed))
        );
    }

    // Inductive step on the durable per-member set of spent waves. The
    // previous histories are arbitrary subsets of the budget: they need not
    // have been produced together, as happens on split or merge.
    #[kani::proof]
    #[kani::unwind(4)]
    fn scc_budget() {
        let limit: u32 = kani::any();
        let wave: u32 = kani::any();
        kani::assume(1 <= wave && wave <= limit && limit <= 16);
        let before = u32::from(kani::any::<u16>());
        let m = member();
        let slot = 1_u32 << (wave - 1);
        kani::assume(before < (1 << wave));
        match m.state {
            MemberState::Unspent => kani::assume(before & slot == 0),
            MemberState::Spent => kani::assume(before & slot != 0),
            MemberState::Failed | MemberState::InFlight => kani::assume(before != 0),
            MemberState::Blocked | MemberState::Unresolved => {}
        }
        let (after, wave_after) = match decide(wave, limit, &[m]) {
            Decision::Dispatch(indices) => {
                assert_eq!(indices.len(), 1);
                assert_eq!(indices[0], 0);
                assert_eq!(before & slot, 0);
                (before | slot, wave)
            }
            Decision::Advance => (before, wave + 1),
            _ => (before, wave),
        };
        // Each member preserves this bound independently; summing over the
        // members of a generation gives N * limit even after a topology change.
        assert!(wave_after <= limit);
        assert_eq!(before & after, before);
        assert!(after < (1 << wave_after));
        assert!(after.count_ones() <= limit);
    }
}
