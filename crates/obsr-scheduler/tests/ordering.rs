use obsr_scheduler::core::{
    lookat::{Lookat, Priority},
    score::{dispatch_score, tail_bucket, with_tail},
};
use proptest::prelude::*;

fn expected_bucket(seconds: u64) -> u64 {
    if seconds == 0 {
        return 0;
    }
    let exponent = seconds.ilog2();
    let sixteenths = (u128::from(seconds) * 16) / (1_u128 << exponent);
    u64::from(exponent) * 16 + (sixteenths as u64 - 16)
}

fn score_inputs() -> impl Strategy<Value = (i8, u16, bool, u64, u64)> {
    (
        any::<i8>(),
        any::<u16>(),
        any::<bool>(),
        prop_oneof![0..=86_400_u64, any::<u64>()],
        prop_oneof![0..=131_071_u64, any::<u64>()],
    )
}

proptest! {
    #[test]
    fn queued_ids_are_returned_exactly_once(events in prop::collection::vec((0_i64..12,0_usize..4),0..64)) {
        let mut queue=Lookat::default();
        let mut pending=std::collections::BTreeSet::new();
        let priorities=[Priority::High,Priority::Med,Priority::Low,Priority::Next];
        for (id,p) in events {
            queue.push(id,priorities[p]);
            pending.insert(id);
            prop_assert_eq!(priorities.iter().map(|&p|queue.len(p)).sum::<usize>(),pending.len());
        }
        while let Some(id)=queue.pop(0){prop_assert!(pending.remove(&id));}
        prop_assert!(pending.is_empty());
    }

    #[test]
    fn lexicographic_score(a in score_inputs(), b in score_inputs()) {
        let rank = |(priority, load, changed, tail, wait): (i8, u16, bool, u64, u64)| {
            (priority, std::cmp::Reverse(load), changed, expected_bucket(tail), wait.min(131_071))
        };
        let score = |(p, load, changed, tail, wait)| dispatch_score(p, load, changed, tail, wait);
        // Hold successively longer prefixes equal to exercise all five levels.
        for rhs in [
            b,
            (a.0, b.1, b.2, b.3, b.4),
            (a.0, a.1, b.2, b.3, b.4),
            (a.0, a.1, a.2, b.3, b.4),
            (a.0, a.1, a.2, a.3, b.4),
        ] {
            prop_assert_eq!(score(a).partial_cmp(&score(rhs)), Some(rank(a).cmp(&rank(rhs))));
        }
        prop_assert_eq!(tail_bucket(score(a)), expected_bucket(a.3));
        let later_tail = score((a.0, a.1, a.2, a.3.max(b.3), a.4));
        prop_assert!(tail_bucket(score(a)) <= tail_bucket(later_tail));
        prop_assert_eq!(with_tail(score(a), b.3), score((a.0, a.1, a.2, b.3, a.4)));
    }
    #[test]
    fn low_progress(priorities in prop::collection::vec(any::<bool>(),11..66)) {
        let mut q = Lookat::default();
        let mut gap = 0;
        for (i,high) in priorities.into_iter().enumerate() {
            q.push(-1,Priority::Low);
            q.push(i as i64,if high {Priority::High} else {Priority::Med});
            gap = if q.pop(0) == Some(-1) {0} else {gap+1};
            prop_assert!(gap <= 10);
        }
    }
}

#[test]
fn critical_path_buckets_keep_long_jobs_distinct_and_scores_exact() {
    let score = |seconds, wait| dispatch_score(i8::MAX, 0, true, seconds, wait);
    for (seconds, bucket) in [(0, 0), (1, 0), (31, 79), (32, 80), (1200, 162), (2400, 178)] {
        assert_eq!(tail_bucket(score(seconds, 0)), bucket, "{seconds} seconds");
    }
    assert!(score(2400, 0) > score(1200, u64::MAX));
    assert_eq!(tail_bucket(score(u64::MAX, 0)), 1023);
    assert_eq!(score(u64::MAX, u64::MAX), ((1_u64 << 52) - 1) as f64);
    assert_eq!(score(u64::MAX, 1) - score(u64::MAX, 0), 1.0);
}

#[test]
fn promotion_preserves_delay_without_holding_up_others() {
    let mut q = Lookat::default();
    q.push(1, Priority::Next);
    q.delay(1, 20);
    q.push(1, Priority::High);
    q.push(2, Priority::Med);
    assert_eq!(q.pop(19), Some(2));
    assert_eq!(q.pop(19), None);
    assert_eq!(q.pop(20), Some(1));
    assert_eq!(q.pop(21), None);
}
