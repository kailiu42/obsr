// Liveness quotient of dispatch(BOUNDS = TLC, BUGS = Set()).
//
// Fix any j in TLC.jobs. Keep its durable phase and attempts, lease and
// heartbeat countdowns, the maximum of its worker penalty countdowns, and the
// facts represented by cancel/report/pending below. Ignore penalties once the
// job leaves the runnable states. Capacity is the existence of an online,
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
// here. Clear leases, heartbeats and bits on retirement, as in dispatch.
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
//
// D-L1 is checked for all runnable/signing jobs, including pending cancel,
// and without using superseded as an early success. The projection preserves
// the observations in D-L2 (building and pending cancel) and D-L3 (active
// and expired), including in the prefix. These two have no capacity or
// recovery premise. The fallback guard used
// here requires zero heartbeat even with Redis down: RedisLoss clears it and
// it cannot be refreshed while Redis is down, so this agrees with raw Reap.
module dispatch_progress {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch_schema.TRANSITIONS from "./dispatch"
  import time.decay from "../common/time"

  // Do not infer concrete claim enablement for a different runnable-key or
  // slot configuration, even if the rest of the quotient remains usable.
  pure val claimWitness =
    TLC.jobs.map(j => TLC.packages.get(j)).size() == 1 and
    TLC.workers.forall(w =>
      TLC.slots.get(w) > 0 and TLC.dispatchers.contains(TLC.routes.get(w)))

  type Progress = {
    phase: str, attempt: int, lease: int, heartbeat: int, penalty: int,
    cancel: bool, report: bool, pending: bool, capacity: bool, redis: bool,
    changesLeft: int
  }
  var p: Progress

  action init = p' = {
    phase: "absent", attempt: 0, lease: 0, heartbeat: 0, penalty: 0,
    cancel: false, report: false, pending: false, capacity: TLC.workers.size() > 0,
    redis: true, changesLeft: 3 * TLC.faults + TLC.workers.size()
  }

  def active = p.phase == "dispatched" or p.phase == "building"
  def scheduled = p.phase == "scheduled"
  def live = active and p.lease > 0
  def expired = active and p.lease == 0
  def reapReady = expired and p.heartbeat == 0

  pure def retire(q: Progress, phase: str): Progress =
    q.with("phase", phase).with("lease", 0).with("heartbeat", 0)
      .with("penalty", if (phase == "scheduled") q.penalty else 0)
      .with("cancel", false).with("report", false).with("pending", false)

  action moveTo(phase: str): bool = all {
    TRANSITIONS.contains((p.phase, phase)),
    p' = retire(p, phase)
  }

  action Enqueue = all {
    p.phase == "absent",
    p' = p.with("phase", "scheduled")
  }

  // An early claim can use a worker other than the one with the max penalty.
  // Only after all penalties clear does the abstraction rely on claim WF.
  action Claim = all {
    scheduled, p.attempt < TLC.attempts, p.capacity,
    p' = p.with("phase", "dispatched").with("attempt", p.attempt + 1)
      .with("lease", TLC.leaseTicks)
      .with("heartbeat", if (p.redis) TLC.heartbeatTicks else 0)
  }
  action ClaimClear = all { claimWitness, p.penalty == 0, Claim }

  action Start = all {
    p.phase == "dispatched", p.lease > 0, p.report or p.cancel,
    p' = p.with("phase", "building")
  }
  action Cancel = any {
    all {
      active, not(p.cancel),
      p' = p.with("cancel", true).with("report", false).with("pending", false)
    },
    all { not(active), moveTo("cancelled") }
  }
  action Accept = all {
    live, not(p.cancel), not(p.report),
    p' = p.with("report", true)
  }
  action Heartbeat = all {
    p.report, p.redis, p.heartbeat < TLC.heartbeatTicks,
    p' = p.with("heartbeat", TLC.heartbeatTicks)
  }
  action Renew = all {
    p.report, p.lease < TLC.leaseTicks,
    p' = p.with("lease", TLC.leaseTicks)
  }
  action Submit = all {
    p.report, not(p.pending),
    p' = p.with("pending", true)
  }

  // No fair result delivery is assumed once cancellation is persisted; only
  // admissible result/release effects are retained, not their payloads.
  action Result = {
    nondet kind = Set("finish", "badhost", "sign", "complete").oneOf()
    val phase = if (kind == "finish") (if (p.cancel) "cancelled" else "scheduled")
                else if (kind == "badhost") "scheduled"
                else if (kind == "sign") "signing" else "finished"
    val q = if (kind == "badhost") p.with("penalty", TLC.badhostTicks) else p
    all {
      live, p.pending or p.cancel, kind != "sign" or not(p.cancel),
      TRANSITIONS.contains((p.phase, phase)),
      p' = retire(q, phase)
    }
  }
  action DeliverResult = all { p.pending, Result }

  action Tick = {
    val lease = decay(p.lease)
    val ticked = p.with("lease", lease).with("heartbeat", decay(p.heartbeat))
      .with("penalty", decay(p.penalty))
      .with("report", p.report and lease > 0).with("pending", p.pending and lease > 0)
    all { ticked != p, p' = ticked }
  }
  action Reap = all { reapReady, moveTo(if (p.cancel) "cancelled" else "scheduled") }
  action GiveUp = all { scheduled, p.attempt >= TLC.attempts, moveTo("failed") }
  action SignSettle = all { p.phase == "signing", moveTo("finished") }
  action Import = all { p.phase == "finished", any { moveTo("done"), moveTo("failed") } }

  action disturb(q: Progress): bool = all {
    p.changesLeft > 0, q != p,
    p' = q.with("changesLeft", p.changesLeft - 1)
  }
  action LoseWorker = {
    nondet keepCapacity = Bool.oneOf()
    nondet keepReport = Bool.oneOf()
    disturb(p.with("capacity", p.capacity and keepCapacity)
      .with("report", p.report and keepReport))
  }
  action GainCapacity = disturb(p.with("capacity", true))
  action Handover = all {
    live, not(p.cancel), not(p.report),
    disturb(p.with("lease", TLC.leaseTicks).with("report", true).with("pending", false))
  }
  action LosePending = disturb(p.with("pending", false))
  action LoseRedis = disturb(p.with("redis", false).with("heartbeat", 0))
  action RecoverRedis = disturb(p.with("redis", true))
  action Idle = p' = p

  action step = any {
    Enqueue, Claim, Start, Cancel, Accept, Heartbeat, Renew, Submit, Result,
    Tick, Reap, GiveUp, SignSettle, Import,
    LoseWorker, GainCapacity, Handover, LosePending, LoseRedis, RecoverRedis, Idle
  }

  temporal fair = all {
    weakFair(Tick, p), weakFair(ClaimClear, p), weakFair(Submit, p),
    weakFair(DeliverResult, p), weakFair(Reap, p), weakFair(GiveUp, p),
    weakFair(SignSettle, p)
  }
  temporal dL1 = (fair and eventually(always(p.capacity))) implies
    always((scheduled or active or p.phase == "signing") implies
      eventually(Set("finished", "done", "failed", "cancelled").contains(p.phase)))
  temporal dL2 = always((not(p.redis) and expired) implies reapReady) and
    (fair implies always((p.phase == "building" and p.cancel) implies
      eventually(p.phase != "building")))
  temporal dL3 = fair implies always(expired implies eventually(not(active)))
  temporal liveness = all { dL1, dL2, dL3 }
}
