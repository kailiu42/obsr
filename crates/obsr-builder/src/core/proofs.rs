// SPDX-License-Identifier: GPL-2.0-or-later

//! Bounded proofs over arithmetic, path guards, and terminal transitions.

use obsr_proto::builder::{MAX_CHUNK_BYTES, MAX_FRAME_BYTES, v1};

use super::{
    SessionState, StartDisposition, checked_chunk_end, checked_span,
    manifest::{insert_entry_id, is_flat_basename},
    validate::frame_len_allowed,
};

#[kani::proof]
fn frame_length_is_bounded_before_decode() {
    let declared: u32 = kani::any();
    assert_eq!(
        frame_len_allowed(declared as usize),
        declared <= MAX_FRAME_BYTES as u32
    );
}

#[kani::proof]
fn disk_spans_and_budget_totals_do_not_wrap() {
    let (offset, size, limit): (u64, u64, u64) = kani::any();
    let widened = u128::from(offset) + u128::from(size);
    let end = checked_span(offset, size, limit);
    assert_eq!(end.is_some(), widened <= u128::from(limit));
    if let Some(end) = end {
        assert_eq!(u128::from(end), widened);
        assert!(offset <= end && end <= limit);
    }
}

#[kani::proof]
fn accepted_chunks_fit_the_remaining_declared_range() {
    let (next, offset, len, limit): (u64, u64, u32, u64) = kani::any();
    let widened = u128::from(offset) + u128::from(len);
    let expected =
        (offset == next && len as usize <= MAX_CHUNK_BYTES && widened <= u128::from(limit))
            .then_some(widened as u64);
    assert_eq!(
        checked_chunk_end(next, offset, len as usize, limit),
        expected
    );
}

#[kani::proof]
#[kani::unwind(9)]
fn unsafe_paths_do_not_become_names() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let name = &bytes[..len];
    let unsafe_path = name.is_empty()
        || name == b"."
        || name == b".."
        || name.contains(&b'/')
        || name.contains(&b'\\');
    assert_eq!(is_flat_basename(name), !unsafe_path);
}

#[kani::proof]
fn duplicate_ids_cannot_enter_a_verified_manifest() {
    let (first, next): (u64, u64) = kani::any();
    // On a two-entry prefix, the set contains at most one prior ID. Model
    // only the insertion result and slot, not the collection's storage.
    let mut previous = None;
    let insert_first = |id| {
        previous = Some(id);
        true
    };
    assert_eq!(insert_entry_id(first, insert_first), first != 0);
    assert_eq!(previous, (first != 0).then_some(first));
    if first != 0 {
        let insert_next = |id| {
            assert_eq!(id, next);
            previous != Some(id)
        };
        assert_eq!(
            insert_entry_id(next, insert_next),
            next != 0 && next != first
        );
    }
}

#[kani::proof]
// Start compares a 32-byte digest; CBMC's memcmp needs an exit check too.
#[kani::unwind(33)]
fn short_session_traces_start_and_finish_at_most_once() {
    let mut session = SessionState::default();
    let mut starts = 0;
    let mut reports = 0;
    let mut verified_seen = false;
    let mut canceled = false;
    for _ in 0..6 {
        let previous = session.outcome();
        match kani::any::<u8>() % 8 {
            0 | 1 => {
                let digest = [u8::from(kani::any::<bool>()); 32];
                if session.start(digest) == Ok(StartDisposition::Started) {
                    starts += 1;
                }
            }
            2 => verified_seen |= session.verified().is_ok(),
            action @ (3 | 4) => {
                let reason = if action == 3 {
                    v1::StopReason::Canceled
                } else {
                    v1::StopReason::LeaseExpired
                };
                let accepted = session.cancel(reason);
                assert_eq!(accepted, previous.is_none());
                if accepted {
                    assert_eq!(session.outcome(), Some(v1::Outcome::Canceled));
                    canceled = true;
                }
            }
            5 => {
                if session.finish(v1::Outcome::Success).is_ok() {
                    assert!(verified_seen && !canceled);
                    reports += 1;
                }
            }
            6 => {
                let accepted = session.disconnect();
                assert_eq!(accepted, previous.is_none());
                if accepted {
                    assert_eq!(session.outcome(), Some(v1::Outcome::InfrastructureFailure));
                }
            }
            _ => {
                if session.finish(v1::Outcome::RecipeFailure).is_ok() {
                    assert!(!canceled);
                    reports += 1;
                }
            }
        }
        if previous.is_some() {
            assert_eq!(session.outcome(), previous);
        }
        assert!(starts <= 1 && reports <= 1);
    }
}
