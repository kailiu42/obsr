use super::*;

// Model the storage by a three-entry membership table. The priority merge and
// selection (including both aging counters) are the production operations.
#[kani::proof]
#[kani::unwind(6)]
fn pop_only_once() {
    let mut queues = [None; 3];
    let mut inserted = [false; 3];
    let mut fairness = Fairness {
        not_med: kani::any_where(|&v: &u8| v <= 3),
        not_low: kani::any_where(|&v: &u8| v <= 10),
    };
    for _ in 0..3 {
        let id = kani::any_where(|&v: &usize| v < 3);
        let p = [Priority::High, Priority::Med, Priority::Low, Priority::Next]
            [usize::from(kani::any::<u8>() & 3)];
        if promote(queues[id], p) {
            queues[id] = Some(p);
        }
        assert!(queues[id].is_some_and(|q| q <= p));
        inserted[id] = true;
    }
    for _ in 0..3 {
        if !queues.contains(&Some(Priority::Low)) {
            for slot in &mut queues {
                if *slot == Some(Priority::Next) {
                    *slot = Some(Priority::Low);
                }
            }
        }
        let selected = fairness.next(|p| {
            let id = queues.iter().position(|q| *q == Some(p))?;
            queues[id] = None;
            Some(id as i64)
        });
        if let Some(id) = selected {
            assert!(inserted[id as usize]);
            inserted[id as usize] = false;
        }
        assert!(fairness.not_low <= 10 && fairness.not_med <= 3);
    }
    assert_eq!(inserted, [false; 3]);
}
