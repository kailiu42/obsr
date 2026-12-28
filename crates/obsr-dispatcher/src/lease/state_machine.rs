//! Exercise the pure kernel with the same command sequence as an independent row model.

use obsr_db::build::jobs::{BuildJobState as Db, CancelMode};
use obsr_proto::worker::v1::JobOutcome;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any, prop_oneof};
use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};

use super::{self as lease, Event, Phase};

const JOB: u64 = 1;
const LEASE: i64 = 12;
const HEARTBEAT_TTL: i64 = 18;
const BADHOST: i64 = 15 * 60;

#[derive(Clone, Copy, Debug)]
enum Version {
    Current,
    EarlierAttempt,
    EarlierLease,
    WrongJob,
    Zero,
}

#[derive(Clone, Copy, Debug)]
enum Worker {
    Start,
    Handover,
    Renew,
    Heartbeat,
    Commit(JobOutcome),
    Release,
}

#[derive(Clone, Copy, Debug)]
enum Request {
    Claim,
    Worker(Version, Worker),
    Elapse(i64),
    Reap { redis_online: bool },
    Cancel(CancelMode),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Accepted,
    Rejected,
    Cancel(CancelMode),
    Replay,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    durable: Db,
    attempt: u32,
    last_lease: u64,
    now: i64,
    deadline: i64,
    heartbeat: Option<i64>,
    cancel: Option<CancelMode>,
    badhost_until: Option<i64>,
    commit: Option<JobOutcome>,
    sign: bool,
}

impl Row {
    fn new(sign: bool) -> Self {
        Self {
            durable: Db::Scheduled,
            attempt: 0,
            last_lease: 0,
            now: 0,
            deadline: 0,
            heartbeat: None,
            cancel: None,
            badhost_until: None,
            commit: None,
            sign,
        }
    }

    fn identifiers(&self, version: Version) -> (u64, u32, u64) {
        match version {
            Version::Current => (JOB, self.attempt, self.last_lease),
            Version::EarlierAttempt => (JOB, self.attempt.saturating_sub(1), self.last_lease),
            Version::EarlierLease => (JOB, self.attempt, self.last_lease.saturating_sub(1)),
            Version::WrongJob => (JOB + 1, self.attempt, self.last_lease),
            Version::Zero => (JOB, self.attempt, 0),
        }
    }
}

#[derive(Clone, Debug)]
struct Reference {
    row: Row,
    reply: Reply,
}

impl ReferenceStateMachine for Reference {
    type State = Self;
    type Transition = Request;

    fn init_state() -> BoxedStrategy<Self> {
        any::<bool>()
            .prop_map(|sign| Self {
                row: Row::new(sign),
                reply: Reply::Accepted,
            })
            .boxed()
    }

    fn transitions(_: &Self) -> BoxedStrategy<Request> {
        let version = prop_oneof![
            10 => Just(Version::Current),
            2 => Just(Version::EarlierAttempt),
            2 => Just(Version::EarlierLease),
            1 => Just(Version::WrongJob),
            1 => Just(Version::Zero),
        ];
        let worker = prop_oneof![
            Just(Worker::Start),
            Just(Worker::Handover),
            Just(Worker::Renew),
            Just(Worker::Heartbeat),
            Just(Worker::Release),
            Just(Worker::Commit(JobOutcome::Succeeded)),
            Just(Worker::Commit(JobOutcome::Failed)),
            Just(Worker::Commit(JobOutcome::Badhost)),
            Just(Worker::Commit(JobOutcome::Unchanged)),
            Just(Worker::Commit(JobOutcome::Genbuildreqs)),
            Just(Worker::Commit(JobOutcome::Unspecified)),
        ];
        prop_oneof![
            5 => Just(Request::Claim),
            12 => (version, worker).prop_map(|(version, worker)| Request::Worker(version, worker)),
            2 => Just(Request::Elapse(1)),
            3 => Just(Request::Elapse(LEASE)),
            1 => Just(Request::Elapse(BADHOST)),
            3 => any::<bool>().prop_map(|redis_online| Request::Reap { redis_online }),
            2 => Just(Request::Cancel(CancelMode::BadHost)),
            2 => Just(Request::Cancel(CancelMode::Kill)),
            2 => Just(Request::Cancel(CancelMode::Discard)),
        ]
        .boxed()
    }

    fn apply(mut state: Self, request: &Request) -> Self {
        state.reply = Self::execute(&mut state.row, *request);
        state
    }
}

impl Reference {
    fn execute(row: &mut Row, request: Request) -> Reply {
        let active = matches!(row.durable, Db::Dispatched | Db::Building);
        match request {
            Request::Claim => {
                if row.durable != Db::Scheduled || row.badhost_until.is_some_and(|t| t > row.now) {
                    return Reply::Rejected;
                }
                row.durable = Db::Dispatched;
                row.attempt += 1;
                row.last_lease += 1;
                row.deadline = row.now + LEASE;
                row.heartbeat = None;
                row.cancel = None;
                row.commit = None;
            }
            Request::Elapse(seconds) => row.now += seconds,
            Request::Cancel(mode) if active => {
                row.cancel = Some(match (row.cancel, mode) {
                    (Some(CancelMode::Discard), _) | (_, CancelMode::Discard) => {
                        CancelMode::Discard
                    }
                    (Some(CancelMode::Kill), _) | (_, CancelMode::Kill) => CancelMode::Kill,
                    _ => CancelMode::BadHost,
                });
            }
            Request::Reap { redis_online }
                if active
                    && row.deadline <= row.now
                    && (!redis_online
                        || row.heartbeat.is_none_or(|t| t + HEARTBEAT_TTL <= row.now)) =>
            {
                row.durable = if row.cancel.is_none() {
                    Db::Scheduled
                } else {
                    Db::Cancelled
                };
            }
            Request::Worker(version, action) => {
                if matches!(action, Worker::Commit(JobOutcome::Unspecified)) {
                    return Reply::Rejected;
                }
                let token = row.identifiers(version);
                let latest = token == (JOB, row.attempt, row.last_lease) && token.2 > 0;
                // An exact replay is a read-only acknowledgement, even after expiry.
                if latest && let (Worker::Commit(outcome), Some(previous)) = (action, row.commit) {
                    return if outcome == previous {
                        Reply::Replay
                    } else {
                        Reply::Conflict
                    };
                }
                if !latest || !active || row.deadline <= row.now {
                    return Reply::Rejected;
                }
                match action {
                    Worker::Start if row.durable == Db::Dispatched => row.durable = Db::Building,
                    Worker::Handover if row.cancel.is_none() => {
                        row.last_lease += 1;
                        row.deadline = row.now + LEASE;
                        row.heartbeat = None;
                    }
                    Worker::Renew => {
                        if let Some(cancel) = row.cancel {
                            return Reply::Cancel(cancel);
                        }
                        row.deadline = row.deadline.max(row.now + LEASE);
                    }
                    Worker::Heartbeat if row.cancel.is_none() => row.heartbeat = Some(row.now),
                    Worker::Commit(outcome) => {
                        let allowed = match row.cancel {
                            None => true,
                            Some(CancelMode::Discard) => false,
                            Some(CancelMode::Kill) => outcome == JobOutcome::Failed,
                            Some(CancelMode::BadHost) => outcome == JobOutcome::Badhost,
                        };
                        if !allowed {
                            return Reply::Rejected;
                        }
                        row.commit = Some(outcome);
                        row.cancel = None;
                        row.durable = match outcome {
                            JobOutcome::Badhost => {
                                row.badhost_until = Some(row.now + BADHOST);
                                Db::Scheduled
                            }
                            JobOutcome::Succeeded if row.sign => Db::Signing,
                            _ => Db::Finished,
                        };
                    }
                    Worker::Release => {
                        row.durable = if row.cancel.is_none() {
                            Db::Scheduled
                        } else {
                            Db::Cancelled
                        };
                    }
                    _ => return Reply::Rejected,
                }
            }
            _ => return Reply::Rejected,
        }
        Reply::Accepted
    }
}

struct Kernel {
    row: Row,
    phase: Phase,
}

impl Kernel {
    fn advance(&mut self, event: Event, target: Db) -> bool {
        let Some(next) = self.phase.step(event) else {
            return false;
        };
        if target != self.row.durable {
            assert!(
                lease::db_edges(self.phase, event).contains(&(self.row.durable, target)),
                "missing durable edge for {event:?}: {:?} → {target:?}",
                self.row.durable
            );
        }
        self.phase = if target == Db::Scheduled {
            Phase::Unassigned
        } else {
            next
        };
        self.row.durable = target;
        true
    }

    fn execute(&mut self, request: Request) -> Reply {
        let now = self.row.now;
        match request {
            Request::Claim => {
                if self
                    .row
                    .badhost_until
                    .is_some_and(|t| lease::badhost_excluded(t, now))
                    || !self.advance(Event::Claim, Db::Dispatched)
                {
                    return Reply::Rejected;
                }
                self.row.attempt += 1;
                self.replace_lease();
                self.row.cancel = None;
                self.row.commit = None;
            }
            Request::Elapse(seconds) => self.row.now += seconds,
            Request::Cancel(mode) => {
                if !self.advance(Event::Cancel, self.row.durable) {
                    return Reply::Rejected;
                }
                self.row.cancel = Some(self.row.cancel.map_or(mode, |old| lease::merge(old, mode)));
            }
            Request::Reap { redis_online } => {
                let heartbeat = if redis_online {
                    self.row.heartbeat
                } else {
                    None
                };
                if !lease::reap_ready(
                    self.row.deadline <= now,
                    heartbeat,
                    now,
                    HEARTBEAT_TTL as u64,
                ) || !self.retire(Event::Reap)
                {
                    return Reply::Rejected;
                }
            }
            Request::Worker(version, action) => return self.worker(version, action),
        }
        Reply::Accepted
    }

    fn worker(&mut self, version: Version, action: Worker) -> Reply {
        let outcome = if let Worker::Commit(outcome) = action {
            let Some(model) = lease::model_outcome(outcome) else {
                return Reply::Rejected;
            };
            Some(model)
        } else {
            None
        };
        let decode = |version| {
            let (job, attempt, lease) = self.row.identifiers(version);
            lease::from_wire(job, attempt, lease)
        };
        let current = decode(Version::Current);
        let presented = decode(version);
        if !current
            .zip(presented)
            .is_some_and(|(current, presented)| lease::matches(current, presented))
        {
            return Reply::Rejected;
        }
        if let (Worker::Commit(outcome), Some(previous)) = (action, self.row.commit) {
            return if outcome == previous {
                Reply::Replay
            } else {
                Reply::Conflict
            };
        }
        let now = self.row.now;
        if self.row.deadline <= now {
            return Reply::Rejected;
        }
        let durable = self.row.durable;
        match (action, outcome) {
            (Worker::Start, _) if self.advance(Event::Start, Db::Building) => {}
            (Worker::Handover, _)
                if self.row.cancel.is_none() && self.advance(Event::Handover, durable) =>
            {
                self.replace_lease();
            }
            (Worker::Renew, _) if self.advance(Event::Renew, durable) => {
                if let Some(mode) = self.row.cancel {
                    return Reply::Cancel(mode);
                }
                self.row.deadline = self.row.deadline.max(now + LEASE);
            }
            (Worker::Heartbeat, _)
                if matches!(self.phase, Phase::Assigned | Phase::Running)
                    && self.row.cancel.is_none() =>
            {
                self.row.heartbeat = Some(now);
            }
            (Worker::Commit(outcome), Some(model)) => {
                if !lease::outcome_allowed(self.row.cancel, &model) {
                    return Reply::Rejected;
                }
                let target = match outcome {
                    JobOutcome::Badhost => Db::Scheduled,
                    JobOutcome::Succeeded if self.row.sign => Db::Signing,
                    _ => Db::Finished,
                };
                if !self.advance(Event::Commit, target) {
                    return Reply::Rejected;
                }
                self.row.commit = Some(outcome);
                self.row.cancel = None;
                if target == Db::Scheduled {
                    self.row.badhost_until = Some(lease::badhost_deadline(now));
                }
            }
            (Worker::Release, _) if self.retire(Event::Release) => {}
            _ => return Reply::Rejected,
        }
        Reply::Accepted
    }

    fn replace_lease(&mut self) {
        self.row.last_lease += 1;
        self.row.deadline = self.row.now + LEASE;
        self.row.heartbeat = None;
    }

    fn retire(&mut self, event: Event) -> bool {
        let target = if self.row.cancel.is_some() {
            Db::Cancelled
        } else {
            Db::Scheduled
        };
        self.advance(event, target)
    }
}

struct LeaseTest;

impl StateMachineTest for LeaseTest {
    type Reference = Reference;
    type SystemUnderTest = Kernel;

    fn init_test(reference: &Reference) -> Kernel {
        Kernel {
            row: Row::new(reference.row.sign),
            phase: Phase::Unassigned,
        }
    }

    fn apply(mut sut: Kernel, reference: &Reference, request: Request) -> Kernel {
        let before = sut.row;
        let reply = sut.execute(request);
        assert_eq!(reply, reference.reply, "{request:?} on {before:?}");
        assert_eq!(sut.row, reference.row, "{request:?} on {before:?}");

        let claimed = reply == Reply::Accepted && matches!(request, Request::Claim);
        let handed_over =
            reply == Reply::Accepted && matches!(request, Request::Worker(_, Worker::Handover));
        assert_eq!(sut.row.attempt, before.attempt + u32::from(claimed));
        assert_eq!(
            sut.row.last_lease,
            before.last_lease + u64::from(claimed || handed_over)
        );
        if claimed {
            assert_eq!(before.durable, Db::Scheduled);
        }
        if matches!(
            reply,
            Reply::Rejected | Reply::Replay | Reply::Conflict | Reply::Cancel(_)
        ) {
            assert_eq!(sut.row, before, "non-writing {request:?} changed the row");
        }
        if before.cancel == Some(CancelMode::Discard) {
            assert_eq!(sut.row.cancel, before.cancel, "discard was weakened");
        }
        sut
    }

    fn check_invariants(sut: &Kernel, reference: &Reference) {
        assert_eq!(
            sut.phase.is_pending(),
            reference.row.durable == Db::Dispatched
        );
        if let Some(active) = Phase::from_active_state(reference.row.durable) {
            assert_eq!(sut.phase, active);
        }
    }
}

prop_state_machine! {
    #[test]
    fn fenced_lease_lifecycle(sequential 16..96 => LeaseTest);
}

#[test]
fn expired_assignments_reject_writes_before_recovery_and_after_reclaim() {
    use Reply::{Accepted, Rejected};
    use Request::{Claim, Elapse, Reap, Worker as Report};
    use Version::{Current, EarlierAttempt, EarlierLease};

    let mut sut = Kernel {
        row: Row::new(false),
        phase: Phase::Unassigned,
    };
    for (request, reply) in [
        (Claim, Accepted),
        (Report(Current, Worker::Handover), Accepted),
        (Report(EarlierLease, Worker::Release), Rejected),
        (Report(Current, Worker::Heartbeat), Accepted),
        (Elapse(LEASE), Accepted),
        (
            Report(Current, Worker::Commit(JobOutcome::Succeeded)),
            Rejected,
        ),
        (Reap { redis_online: true }, Rejected),
        (
            Reap {
                redis_online: false,
            },
            Accepted,
        ),
        (Claim, Accepted),
        (
            Report(EarlierAttempt, Worker::Commit(JobOutcome::Badhost)),
            Rejected,
        ),
        (
            Report(Current, Worker::Commit(JobOutcome::Succeeded)),
            Accepted,
        ),
    ] {
        assert_eq!(sut.execute(request), reply, "{request:?}");
    }
    assert_eq!(sut.row.durable, Db::Finished);
    assert_eq!((sut.row.attempt, sut.row.last_lease), (2, 3));
}
