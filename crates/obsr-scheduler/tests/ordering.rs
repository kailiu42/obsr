use obsr_scheduler::core::{
    lookat::{Lookat, Priority},
    score::{dispatch_score, needed},
};
use proptest::prelude::*;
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
    fn lexicographic_score(a: i8,b:i8,l:u16,m:u16,changed:bool,n:u64,t:u64,u:u64) {
        let score = |p,load,wait| dispatch_score(p,load,changed,n,wait);
        let s = score(a,l,t);
        prop_assert!(s <= score(a.max(b),l,t));
        prop_assert!(s >= score(a,l.max(m),t));
        prop_assert!(s <= score(a,l,t.max(u)));
        prop_assert_eq!(needed(s),n.min(1023));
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
