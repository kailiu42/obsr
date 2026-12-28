//! Bit-precise proofs of the lease kernel's arithmetic and finite state rules.

use std::time::Duration;

use obsr_db::build::jobs::{BADHOST_PENALTY, BuildJobState, CancelMode};
use obsr_db::transitions::StateMachine;
use obsr_model::types::ResourceVector;

use super::badhost::effective_badhost_excluded;
use super::{
    Event, PHASE_TRANSITIONS, Phase, backoff, badhost_deadline, badhost_excluded, credit, db_edges,
    fits, from_wire, matches, merge, model_cancel, not_after, reap_ready, renew_due,
    resource_credit, wire_cancel,
};

#[kani::proof]
fn invalid_wire_tokens_are_fenced() {
    let job: u64 = kani::any();
    let attempt: u32 = kani::any();
    let lease: u64 = kani::any();
    assert_eq!(
        from_wire(job, attempt, lease).is_some(),
        (1..=i64::MAX as u64).contains(&job)
            && (1..=i32::MAX as u32).contains(&attempt)
            && (1..=i64::MAX as u64).contains(&lease)
    );
}

#[kani::proof]
fn superseded_tokens_are_fenced() {
    let (job, attempt, lease, replacement): (u16, u16, u16, u16) = kani::any();
    kani::assume(job > 0 && attempt > 0 && lease > 0 && replacement > 0);
    let (job, attempt, lease) = (u64::from(job), u32::from(attempt), u64::from(lease));
    let current = from_wire(job, attempt, lease).unwrap();
    assert!(matches(current, current));

    if u32::from(replacement) < attempt {
        let stale = from_wire(job, u32::from(replacement), lease).unwrap();
        assert!(!matches(current, stale));
    }
    if u64::from(replacement) < lease {
        let stale = from_wire(job, attempt, u64::from(replacement)).unwrap();
        assert!(!matches(current, stale));
    }
    if u64::from(replacement) != job {
        let other_job = from_wire(u64::from(replacement), attempt, lease).unwrap();
        assert!(!matches(current, other_job));
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn phase_steps_are_listed_and_project_to_durable_edges() {
    let phase: Phase = kani::any();
    let event: Event = kani::any();
    let next = phase.step(event);
    let mut listed = None;
    for &(from, on, to) in PHASE_TRANSITIONS {
        if from == phase && on == event {
            assert!(listed.is_none());
            listed = Some(to);
        }
    }
    assert_eq!(next, listed);

    let edges = db_edges(phase, event);
    assert_eq!(
        edges.len(),
        match (next, event) {
            (Some(_), Event::Claim | Event::Start) => 1,
            (Some(_), Event::Release | Event::Reap) => 2,
            (Some(_), Event::Commit) => 3,
            _ => 0,
        }
    );
    // Pick an arbitrary projected edge rather than unrolling two nested scans.
    let index = usize::from(kani::any::<u8>());
    if let Some(&edge) = edges.get(index) {
        let mut allowed = false;
        for &transition in BuildJobState::TRANSITIONS {
            allowed |= transition == edge;
        }
        assert!(allowed);
    }
}

fn cancel_mode() -> CancelMode {
    match kani::any::<u8>() {
        0 => CancelMode::BadHost,
        1 => CancelMode::Kill,
        _ => CancelMode::Discard,
    }
}

#[kani::proof]
fn cancellation_merge_is_sticky_and_order_independent() {
    let (a, b, c) = (cancel_mode(), cancel_mode(), cancel_mode());
    assert_eq!(merge(a, b), merge(b, a));
    assert_eq!(merge(merge(a, b), c), merge(a, merge(b, c)));
    assert_eq!(merge(a, a), a);
    assert_eq!(merge(a, CancelMode::Discard), CancelMode::Discard);
    assert_eq!(
        merge(CancelMode::Kill, CancelMode::BadHost),
        CancelMode::Kill
    );
    assert_eq!(model_cancel(wire_cancel(a)), Some(a));
}

#[kani::proof]
fn backoff_stays_bounded() {
    let (base, cap, failures, jitter): (u64, u64, u32, u8) = kani::any();
    let ceiling = backoff(base, cap, failures, 0);
    let delay = backoff(base, cap, failures, jitter);
    assert!(ceiling <= cap);
    assert!((ceiling - ceiling / 4..=ceiling).contains(&delay));
    if base > 0 && failures >= u64::BITS {
        assert_eq!(ceiling, cap);
    }
}

#[kani::proof]
fn backoff_is_monotone_for_fixed_jitter() {
    let (base, cap, failures, jitter): (u16, u16, u8, u8) = kani::any();
    let (base, cap, failures) = (u64::from(base), u64::from(cap), u32::from(failures));
    assert!(backoff(base, cap, failures, jitter) <= backoff(base, cap, failures + 1, jitter));
}

#[kani::proof]
fn badhost_penalty_saturates_at_the_timestamp_limit() {
    let now: i64 = kani::any();
    let until = badhost_deadline(now);
    let expected = i128::from(now) + i128::from(BADHOST_PENALTY.as_secs());
    assert_eq!(until, i64::try_from(expected).unwrap_or(i64::MAX));
    assert!(!badhost_excluded(until, until));
    if now < i64::MAX {
        assert!(badhost_excluded(until, until - 1));
        assert!(badhost_excluded(until, now));
    }
}

#[kani::proof]
fn badhost_effective_window_requires_matching_generation_and_live_deadline() {
    let deadline: Option<i64> = kani::any();
    let generation: Option<i64> = kani::any();
    let current: i64 = kani::any();
    let now: i64 = kani::any();
    let expected = match (deadline, generation) {
        (None, _) => false,
        (Some(until), Some(recorded)) => recorded == current && now < until,
        (Some(until), None) => current == 0 && i128::from(now) + (86_400 - 900) < i128::from(until),
    };
    assert_eq!(
        effective_badhost_excluded(deadline, generation, current, now),
        expected
    );
}

#[kani::proof]
fn capability_expiry_is_bounded_by_the_signed_lifetime() {
    let (issued, deadline): (u64, u64) = kani::any();
    let expires = not_after(issued, deadline);
    assert!(expires <= issued.saturating_add(24 * 60 * 60));
    assert!(expires <= deadline.saturating_add(60));
    if (issued..=issued.saturating_add(24 * 60 * 60 - 60)).contains(&deadline) {
        assert_eq!(expires, deadline.saturating_add(60));
    }
}

#[kani::proof]
fn renew_is_due_at_two_thirds_of_the_lease() {
    let (remaining, duration): (u32, u32) = kani::any();
    let (remaining, duration) = (u64::from(remaining), u64::from(duration));
    assert_eq!(
        renew_due(
            Duration::from_nanos(remaining),
            Duration::from_nanos(duration)
        ),
        remaining <= 2 * duration / 3
    );
}

#[kani::proof]
fn credit_is_saturating() {
    let (ready, pending): (u32, u32) = kani::any();
    assert_eq!(
        credit(ready, pending),
        ready.checked_sub(pending).unwrap_or(0)
    );
}

#[kani::proof]
fn resource_debits_cannot_increase_capacity_or_wrap() {
    let (cpu_millis, memory_bytes, disk_bytes) = kani::any::<(u64, u64, u64)>();
    let free = ResourceVector {
        cpu_millis,
        memory_bytes,
        disk_bytes,
    };
    let (cpu_millis, memory_bytes, disk_bytes) = kani::any::<(u64, u64, u64)>();
    let charge = ResourceVector {
        cpu_millis,
        memory_bytes,
        disk_bytes,
    };
    let remaining = resource_credit(free, charge);
    assert!(fits(remaining, free));
    if fits(charge, free) {
        assert_eq!(remaining.cpu_millis + charge.cpu_millis, free.cpu_millis);
        assert_eq!(
            remaining.memory_bytes + charge.memory_bytes,
            free.memory_bytes
        );
        assert_eq!(remaining.disk_bytes + charge.disk_bytes, free.disk_bytes);
    } else {
        assert!(!super::has_resource_credit(remaining));
    }
}

#[kani::proof]
fn reaping_requires_an_expired_lease_and_no_fresh_heartbeat() {
    let (now, last_seen, ttl, expired): (i64, Option<i64>, u64, bool) = kani::any();
    let stale = last_seen.is_none_or(|seen| i128::from(now) - i128::from(seen) >= i128::from(ttl));
    assert_eq!(reap_ready(expired, last_seen, now, ttl), expired && stale);
}
