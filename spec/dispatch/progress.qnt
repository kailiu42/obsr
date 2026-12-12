// Liveness quotient of dispatch(BOUNDS = TLC, BUGS = Set()).
//
// Fix any j in TLC.jobs. Keep its durable phase and attempts, lease and
// heartbeat countdowns, the maximum of its worker penalty countdowns, and the
// facts represented by cancel/report/pending/reserved below. Ignore penalties
// once the job leaves the runnable states. Capacity is the existence of an online,
// non-draining worker, irrespective of penalties. Since worker availability
// stabilizes, eventual permanent capacity is equivalent to some worker
// eventually remaining available. Both revisions share a runnable key:
// Enqueue and Supersede preserve key exclusion, and no other action enters
// the runnable states from outside. Consequently, when j is scheduled, no
// other job occupies a slot. Routes always name a dispatcher.
//
// The cancel bit records a persisted cancellation on an active row. In an
// active, live, uncancelled row, report means accepted and owned, and pending
// means the bag contains a commit or finish for the exact current token.
// Outside that case both bits are false. Stale deliveries stutter. Current
// AssignJob acceptance can set report, and
// current CommitResult/JobFinished delivery can change the durable phase
// even after a disconnect. Sign choice and result payload are nondeterministic
// here. Clear leases, heartbeats and cancel/report/pending on retirement.
//
// For the projected job j, reserved means another job k has replaces == j.
// Active Supersede sets reserved and persists discard, even if cancel was
// already true. Discard cannot commit back to the queue or reach signing
// or import. Retirement preserves the reservation until the successor is
// enqueued. Nonactive Supersede cancels the old job and enqueues the successor
// atomically, so neither projection sees a reservation.
//
// Every concrete step projects to a step below or Idle for this j, including
// faults at arbitrary points. Only disconnect, connect, handover, message
// loss, Redis loss/recovery, and drain may need to spend a disturbance.
// Duplicate delivery uses the normal delivery effect; the keep flag is
// immaterial to this quotient. Failover changes neither the retained facts
// nor the availability of a current-epoch action. Off-job traffic stutters
// except for shared timers/capacity/fault effects. For each crash/session
// fault there can be at most one subsequent Connect, and for fixed j at most
// one Resume to that session: Claim already installs the current session,
// and Resume makes the session match. Each RedisLoss permits at most one
// RedisRecover, and Drain is one-way per worker. Thus the counter below
// suffices without changing the concrete fault budget or requiring recovery.
// It permits every prefix; only a finite suffix argument uses its monotonicity.
//
// Fairness transfer is in the concrete -> quotient direction. For each
// action listed in fair, if its quotient guard holds continuously then:
//   * Tick can change j's countdowns; Reap, GiveUp and SignSettle have an
//     enabled concrete instance for j. The matching concrete fair action
//     projects to the indicated action.
//   * ClaimClear requires all penalties zero and capacity. Key exclusion and
//     the available worker's route/slot make claimFor(j) enabled. Any claim
//     made under this guard projects to ClaimClear, whatever worker it uses.
//   * Submit implies reporting and no current result in the bag. Finish is
//     enabled and any occurrence of the concrete Commit-or-Finish family
//     inserts a current message, hence projects to Submit.
//   * DeliverResult: after the last disturbance and last claim of j the
//     current token cannot rotate. If pending stays true without taking this
//     action, some current commit/finish remains queued, enabling its kind's
//     delivery continuously. Per-kind fairness cannot keep choosing stale
//     messages: only finitely many remain and Deliver removes them. Delivery
//     of the current live uncancelled commit or finish retires the active
//     row (an active row has empty committed, reset by Claim). This occurrence
//     projects to DeliverResult. No per-message fairness is required.
//   * EnqueueReserved implies j is no longer runnable. The reservation keeps
//     its successor absent, and the two-job key has no other contender. The
//     reservation's concrete enqueue is continuously enabled, using the stored
//     sign flag and the current epoch, regardless of workers and Redis.
//
// D-L1 is checked for all runnable/signing jobs, including pending cancel,
// and without using superseded as an early success. The projection preserves
// the observations in D-L2 (building and pending cancel) and D-L3 (active
// and expired), including in the prefix. These two have no capacity or
// recovery premise. The fallback guard used
// here requires zero heartbeat even with Redis down: RedisLoss clears it and
// it cannot be refreshed while Redis is down, so this agrees with raw Reap.
// S1 needs no capacity premise: discard stops lease and heartbeat refresh,
// so the old job retires without a retry and reserved enqueue can proceed.
module progress_relation {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch_schema.TRANSITIONS from "./dispatch"
  import time.decay from "../common/time"

  // Do not infer concrete claim enablement for a different runnable-key or
  // slot configuration, even if the rest of the quotient remains usable.
  pure val claimWitness =
    TLC.jobs.size() == 2 and TLC.jobs.map(j => TLC.packages.get(j)).size() == 1 and
    TLC.workers.forall(w =>
      TLC.slots.get(w) > 0 and TLC.dispatchers.contains(TLC.routes.get(w)))

  type Progress = {
    phase: str, attempt: int, lease: int, heartbeat: int, penalty: int,
    cancel: bool, report: bool, pending: bool, reserved: bool, capacity: bool, redis: bool,
    changesLeft: int
  }
  pure val initial: Progress = {
    phase: "absent", attempt: 0, lease: 0, heartbeat: 0, penalty: 0,
    cancel: false, report: false, pending: false, reserved: false, capacity: TLC.workers.size() > 0,
    redis: true, changesLeft: 3 * TLC.faults + TLC.workers.size()
  }

  pure def active(q: Progress): bool = q.phase == "dispatched" or q.phase == "building"
  pure def scheduled(q: Progress): bool = q.phase == "scheduled"
  pure def runnable(q: Progress): bool = scheduled(q) or active(q)
  pure def live(q: Progress): bool = active(q) and q.lease > 0
  pure def expired(q: Progress): bool = active(q) and q.lease == 0
  pure def reapReady(q: Progress): bool = expired(q) and q.heartbeat == 0

  pure def retire(q: Progress, phase: str): Progress =
    q.with("phase", phase).with("lease", 0).with("heartbeat", 0)
      .with("penalty", if (phase == "scheduled") q.penalty else 0)
      .with("cancel", false).with("report", false).with("pending", false)

  pure def moveTo(q: Progress, phase: str): Set[Progress] =
    if (TRANSITIONS.contains((q.phase, phase))) Set(retire(q, phase)) else Set()

  pure def enqueue(q: Progress): Set[Progress] =
    if (q.phase == "absent") Set(q.with("phase", "scheduled")) else Set()

  pure def enqueueReserved(q: Progress): Set[Progress] =
    if (q.reserved and not(runnable(q))) Set(q.with("reserved", false)) else Set()

  // An early claim can use a worker other than the one with the max penalty.
  // Only after all penalties clear does the abstraction rely on claim WF.
  pure def claim(q: Progress): Set[Progress] =
    if (scheduled(q) and q.attempt < TLC.attempts and q.capacity)
      Set(q.with("phase", "dispatched").with("attempt", q.attempt + 1)
        .with("lease", TLC.leaseTicks)
        .with("heartbeat", if (q.redis) TLC.heartbeatTicks else 0))
    else Set()

  pure def start(q: Progress): Set[Progress] =
    if (q.phase == "dispatched" and q.lease > 0 and (q.report or q.cancel))
      Set(q.with("phase", "building"))
    else Set()

  pure def requestCancel(q: Progress): Progress =
    q.with("cancel", true).with("report", false).with("pending", false)

  pure def cancel(q: Progress): Set[Progress] =
    if (not(active(q))) moveTo(q, "cancelled")
    else if (not(q.cancel)) Set(requestCancel(q))
    else Set()

  pure def supersede(q: Progress): Set[Progress] =
    if (active(q) and not(q.reserved)) Set(requestCancel(q).with("reserved", true)) else Set()

  pure def accept(q: Progress): Set[Progress] =
    if (live(q) and not(q.cancel) and not(q.report)) Set(q.with("report", true)) else Set()

  pure def heartbeat(q: Progress): Set[Progress] =
    if (q.report and q.redis and q.heartbeat < TLC.heartbeatTicks)
      Set(q.with("heartbeat", TLC.heartbeatTicks))
    else Set()

  pure def renew(q: Progress): Set[Progress] =
    if (q.report and q.lease < TLC.leaseTicks) Set(q.with("lease", TLC.leaseTicks)) else Set()

  pure def submit(q: Progress): Set[Progress] =
    if (q.report and not(q.pending)) Set(q.with("pending", true)) else Set()

  // No fair result delivery is assumed once cancellation is persisted; only
  // admissible result/release effects are retained, not their payloads. While
  // reserved, discard dominates every other cancel mode and only release applies.
  pure def result(q: Progress): Set[Progress] =
    if (not(live(q)) or not(q.pending or q.cancel)) Set()
    else {
      val release = moveTo(q, if (q.cancel) "cancelled" else "scheduled")
      if (q.reserved) release
      else Set(
        release,
        moveTo(q.with("penalty", TLC.badhostTicks), "scheduled"),
        moveTo(q, "finished"),
        if (not(q.cancel)) moveTo(q, "signing") else Set()
      ).flatten()
    }

  pure def tick(q: Progress): Set[Progress] = {
    val lease = decay(q.lease)
    val ticked = q.with("lease", lease).with("heartbeat", decay(q.heartbeat))
      .with("penalty", decay(q.penalty))
      .with("report", q.report and lease > 0).with("pending", q.pending and lease > 0)
    if (ticked != q) Set(ticked) else Set()
  }

  pure def reap(q: Progress): Set[Progress] =
    if (reapReady(q)) moveTo(q, if (q.cancel) "cancelled" else "scheduled") else Set()

  pure def giveUp(q: Progress): Set[Progress] =
    if (scheduled(q) and q.attempt >= TLC.attempts) moveTo(q, "failed") else Set()

  pure def signSettle(q: Progress): Set[Progress] =
    if (q.phase == "signing") moveTo(q, "finished") else Set()

  pure def imported(q: Progress): Set[Progress] =
    if (q.phase == "finished") moveTo(q, "done").union(moveTo(q, "failed")) else Set()

  pure def disturbances(q: Progress): Set[Progress] =
    if (q.changesLeft <= 0) Set()
    else {
      val candidates = Set(
        q.with("capacity", false), q.with("report", false),
        q.with("capacity", false).with("report", false),
        q.with("capacity", true), q.with("pending", false),
        q.with("redis", false).with("heartbeat", 0), q.with("redis", true)
      )
      val handover = if (live(q) and not(q.cancel) and not(q.report))
        Set(q.with("lease", TLC.leaseTicks).with("report", true).with("pending", false))
      else Set()
      candidates.union(handover).exclude(Set(q))
        .map(successor => successor.with("changesLeft", q.changesLeft - 1))
    }

  pure def successors(q: Progress): Set[Progress] =
    Set(
      Set(q), enqueue(q), enqueueReserved(q), claim(q), start(q), cancel(q),
      supersede(q), accept(q), heartbeat(q), renew(q), submit(q), result(q),
      tick(q), reap(q), giveUp(q), signSettle(q), imported(q), disturbances(q)
    ).flatten()

  pure def allows(before: Progress, after: Progress): bool = successors(before).contains(after)
}

module dispatch_progress {
  import progress_relation.*

  var p: Progress
  action init = p' = initial

  action step = {
    nondet successor = successors(p).oneOf()
    p' = successor
  }

  // Fair actions choose from the same successor sets, with stronger guards
  // where required for concrete enablement.
  action Tick = {
    nondet successor = tick(p).oneOf()
    p' = successor
  }
  action ClaimClear = {
    nondet successor = claim(p).oneOf()
    all { claimWitness, p.penalty == 0, p' = successor }
  }
  action Submit = {
    nondet successor = submit(p).oneOf()
    p' = successor
  }
  action DeliverResult = {
    nondet successor = result(p).oneOf()
    all { p.pending, p' = successor }
  }
  action Reap = {
    nondet successor = reap(p).oneOf()
    p' = successor
  }
  action GiveUp = {
    nondet successor = giveUp(p).oneOf()
    p' = successor
  }
  action SignSettle = {
    nondet successor = signSettle(p).oneOf()
    p' = successor
  }
  action EnqueueReserved = {
    nondet successor = enqueueReserved(p).oneOf()
    p' = successor
  }

  temporal fair = all {
    weakFair(Tick, p), weakFair(ClaimClear, p), weakFair(Submit, p),
    weakFair(DeliverResult, p), weakFair(Reap, p), weakFair(GiveUp, p),
    weakFair(SignSettle, p), weakFair(EnqueueReserved, p)
  }
  temporal dL1 = (fair and eventually(always(p.capacity))) implies
    always((runnable(p) or p.phase == "signing") implies
      eventually(Set("finished", "done", "failed", "cancelled").contains(p.phase)))
  temporal dL2 = always((not(p.redis) and expired(p)) implies reapReady(p)) and
    (fair implies always((p.phase == "building" and p.cancel) implies
      eventually(p.phase != "building")))
  temporal dL3 = fair implies always(expired(p) implies eventually(not(active(p))))
  temporal s1 = fair implies always(p.reserved implies eventually(not(p.reserved)))
  temporal liveness = all { dL1, dL2, dL3, s1 }
}
