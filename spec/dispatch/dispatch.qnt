module dispatch_schema {
  import build_jobs.* from "../common/build_jobs"
  export build_jobs.*
}

module dispatch_bounds {
  type Bounds = {
    jobs: Set[int], packages: int -> int, workers: Set[int], slots: int -> int,
    dispatchers: Set[int], routes: int -> int, attempts: int, leaseTicks: int, heartbeatTicks: int,
    badhostTicks: int, resourceRetries: int, faults: int, crashes: int, sessionDrops: int, failovers: int,
    redisLosses: int, losses: int, duplicates: int, trackEdges: bool
  }
  pure val TLC: Bounds = {
    jobs: Set(1, 2), packages: Map(1 -> 1, 2 -> 1),
    workers: Set(1, 2), slots: Map(1 -> 1, 2 -> 1), dispatchers: Set(1, 2),
    routes: Map(1 -> 1, 2 -> 2),
    attempts: 2, leaseTicks: 2, heartbeatTicks: 2, badhostTicks: 2, resourceRetries: 1,
    faults: 2, crashes: 1, sessionDrops: 1, failovers: 1, redisLosses: 1,
    losses: 1, duplicates: 1, trackEdges: false
  }
  // One claim beyond the resource retry limit, so either cap can bind first.
  // Keep this a literal: Quint 0.35 cannot flatten a value derived from TLC.
  pure val HEAL: Bounds = {
    jobs: Set(1, 2), packages: Map(1 -> 1, 2 -> 1),
    workers: Set(1, 2), slots: Map(1 -> 1, 2 -> 1), dispatchers: Set(1, 2),
    routes: Map(1 -> 1, 2 -> 2),
    attempts: 3, leaseTicks: 2, heartbeatTicks: 2, badhostTicks: 2, resourceRetries: 1,
    faults: 2, crashes: 1, sessionDrops: 1, failovers: 1, redisLosses: 1,
    losses: 1, duplicates: 1, trackEdges: false
  }
  pure val SIM: Bounds = TLC.with("jobs", Set(1, 2, 3))
    .with("packages", Map(1 -> 1, 2 -> 1, 3 -> 2))
    .with("workers", Set(1, 2, 3)).with("slots", Map(1 -> 1, 2 -> 1, 3 -> 1))
    .with("routes", Map(1 -> 1, 2 -> 2, 3 -> 1))
}

module dispatch {
  import dispatch_schema.*
  import dispatch_bounds.Bounds
  import bag.* from "../common/bag"
  import time.* from "../common/time"

  const BOUNDS: Bounds
  const BUGS: Set[str]
  pure val JOBS = BOUNDS.jobs
  pure val PKG_OF = BOUNDS.packages
  pure val WORKERS = BOUNDS.workers
  pure val SLOTS = BOUNDS.slots
  pure val DISPATCHERS = BOUNDS.dispatchers
  pure val MAX_ATTEMPTS = BOUNDS.attempts
  pure val LEASE_TICKS = BOUNDS.leaseTicks
  pure val HEARTBEAT_TICKS = BOUNDS.heartbeatTicks
  pure val BADHOST_TICKS = BOUNDS.badhostTicks
  pure val RESOURCE_RETRIES = BOUNDS.resourceRetries
  pure val FAULT_BUDGET = BOUNDS.faults
  pure val CRASH_BUDGET = BOUNDS.crashes
  pure val DROP_SESSION_BUDGET = BOUNDS.sessionDrops
  pure val FAILOVER_BUDGET = BOUNDS.failovers
  pure val REDIS_LOSS_BUDGET = BOUNDS.redisLosses
  pure val LOSS_BUDGET = BOUNDS.losses
  pure val DUPLICATE_BUDGET = BOUNDS.duplicates

  type Token = { attempt: int, lease: int, worker: int }
  type Message = { kind: str, token: Token, payload: str }
  type Penalty = { ticks: int, replica: int, generation: int }
  type Row = {
    status: str, attempt: int, lastLease: int, leaseTicks: int,
    worker: int, session: int, cancel: str, committed: str, sign: bool,
    resourceRetries: int, claimedBadhostGeneration: int,
    badhosts: int -> Penalty
  }
  type Job = {
    row: Row,
    // Session-local acceptance and the current assignment's heartbeat/route.
    accepted: bool, informed: str, heartbeat: int, messages: Set[Message],
    // A newer revision of the same runnable key may have to wait for discard.
    replaces: int,
    superseded: bool
  }
  type Worker = {
    route: int, session: int, online: bool, draining: bool, restarted: bool,
    incarnation: int, badhostGeneration: int
  }
  type Ghost = {
    issuanceOk: bool, commitOk: bool, monotone: bool, transitionOk: bool, epochOk: bool,
    badhostOk: bool, renewOk: bool, lastEdge: (str, str), edgesSeen: Set[(str, str)]
  }
  type State = {
    jobs: int -> Job, workers: int -> Worker, sequence: int, epoch: int,
    redis: bool, faults: str -> int, ghost: Ghost
  }
  var state: State

  pure val OUTCOMES = Set("succeeded", "failed", "badhost")
  pure val CANCEL_MODES = Set("kill", "discard", "badhost")
  pure val MESSAGE_KINDS = Set("assign", "cancel", "renew", "commit", "finish")
  pure val NO_EDGE = ("", "")
  pure val NO_PENALTY = { ticks: 0, replica: 0, generation: 0 }

  pure val emptyJob: Job = {
    row: {
      status: "absent", attempt: 0, lastLease: 0, leaseTicks: 0, worker: 0, session: 0,
      cancel: "", committed: "", sign: false, resourceRetries: 0,
      claimedBadhostGeneration: 0, badhosts: WORKERS.mapBy(_ => NO_PENALTY)
    },
    accepted: false, informed: "", heartbeat: 0, messages: Set(),
    replaces: 0, superseded: false
  }

  pure val initialState: State = {
    jobs: JOBS.mapBy(_ => emptyJob),
    workers: WORKERS.mapBy(w => {
      route: BOUNDS.routes.get(w), session: 1, online: true, draining: false,
      restarted: false, incarnation: 1, badhostGeneration: 0
    }),
    sequence: 0, epoch: 1, redis: true,
    faults: Map("crash" -> 0, "session" -> 0, "leader" -> 0, "redis" -> 0,
                "loss" -> 0, "duplicate" -> 0, "clear" -> 0),
    ghost: {
      issuanceOk: true, commitOk: true, monotone: true, transitionOk: true, epochOk: true,
      badhostOk: true, renewOk: true, lastEdge: NO_EDGE, edgesSeen: Set()
    }
  }
  action init = state' = initialState

  def job(j: int): Job = state.jobs.get(j)
  def row(j: int): Row = job(j).row
  def worker(w: int): Worker = state.workers.get(w)
  pure def active(row: Row): bool = Set("dispatched", "building").contains(row.status)
  pure def runnable(row: Row): bool = row.status == "scheduled" or active(row)
  pure def cancellable(row: Row): bool =
    runnable(row) or Set("signing", "finished").contains(row.status)
  pure def token(row: Row): Token =
    { attempt: row.attempt, lease: row.lastLease, worker: row.worker }
  pure def message(kind: str, t: Token, payload: str): Message =
    { kind: kind, token: t, payload: payload }

  // lastLease is the high-water mark; the nullable PG lease_id and session_id
  // exist only in active rows. Keep the high-water mark across retries.
  pure def current(row: Row, t: Token): bool = active(row) and t == token(row)
  pure def lockLive(row: Row, t: Token): bool = current(row, t) and row.leaseTicks > 0
  def owned(j: int): bool =
    if (active(row(j))) {
      val w = worker(row(j).worker)
      w.online and w.session == row(j).session
    } else false
  def reporting(j: int): bool = job(j).accepted and owned(j) and row(j).leaseTicks > 0

  // Monotone predicate summaries, not a cross-product of historical logs.
  // Only the deterministic witness runner enables edge history.
  pure def writeJob(s: State, j: int, nextJob: Job): State = {
    val before = s.jobs.get(j).row
    val after = nextJob.row
    val edge = (before.status, after.status)
    val changed = before.status != after.status
    // A claim or session transfer issues a new credential. Compare the
    // actual write with the pre-transaction sequence, not with itself.
    val issued = active(after) and (not(active(before)) or before.session != after.session)
    val valid = if (before.status == "absent") INITIAL.contains(after.status)
                else TRANSITIONS.contains(edge)
    val track = BOUNDS.trackEdges and changed
    s.with("jobs", s.jobs.set(j, nextJob)).with("ghost",
      s.ghost
        .with("issuanceOk", s.ghost.issuanceOk and (not(issued) or after.lastLease > s.sequence))
        .with("monotone", s.ghost.monotone and before.attempt <= after.attempt
                         and before.lastLease <= after.lastLease)
        .with("transitionOk", s.ghost.transitionOk and (not(changed) or valid))
        .with("lastEdge", if (track) edge else NO_EDGE)
        .with("edgesSeen", if (track and before.status != "absent")
          s.ghost.edgesSeen.union(Set(edge)) else s.ghost.edgesSeen))
  }

  pure def noteEpoch(s: State, e: int): State =
    s.with("ghost", s.ghost.with("epochOk", s.ghost.epochOk and e == s.epoch))

  pure def retired(a: Job, status: str): Job =
    a.with("row", a.row.with("status", status).with("leaseTicks", 0).with("session", 0))
      .with("accepted", false).with("informed", "").with("heartbeat", 0)

  pure def queued(a: Job, m: Message): Job = a.with("messages", send(a.messages, m))

  pure def faultLimit(f: str): int =
    if (f == "crash") CRASH_BUDGET
    else if (f == "session") DROP_SESSION_BUDGET
    else if (f == "leader") FAILOVER_BUDGET
    else if (f == "redis") REDIS_LOSS_BUDGET
    else if (f == "loss") LOSS_BUDGET
    else if (f == "clear") FAULT_BUDGET
    else DUPLICATE_BUDGET

  def faultAvailable(f: str): bool =
    state.faults.get(f) < faultLimit(f) and
    (state.faults.get("crash") + state.faults.get("session") + state.faults.get("leader")
      + state.faults.get("redis") + state.faults.get("loss") + state.faults.get("duplicate")
      + state.faults.get("clear"))
      < FAULT_BUDGET

  pure def spend(s: State, f: str): State =
    s.with("faults", s.faults.setBy(f, n => n + 1))

  def noRunnableRevision(j: int): bool =
    JOBS.forall(k => k == j or PKG_OF.get(k) != PKG_OF.get(j) or not(runnable(row(k))))

  def mayEnqueue(j: int): bool =
    row(j).status == "absent" and noRunnableRevision(j) and
    // A reserved revision takes precedence over a separate create of that key.
    JOBS.forall(k => k == j or PKG_OF.get(k) != PKG_OF.get(j) or job(k).replaces == 0)

  // PgBuildJobs::create + SchedulerEpoch::fence + build_jobs_runnable_key.
  action enqueueAt(j: int, e: int, sign: bool): bool = all {
    e == state.epoch, mayEnqueue(j),
    job(j).replaces == 0 or row(j).sign == sign,
    state' = noteEpoch(writeJob(state, j, job(j)
      .with("row", row(j).with("status", "scheduled").with("sign", sign))
      .with("replaces", 0)), e)
  }
  action Enqueue = {
    nondet j = JOBS.filter(mayEnqueue).oneOf()
    nondet sign = (if (job(j).replaces == 0) Bool else Set(row(j).sign)).oneOf()
    nondet e = 1.to(state.epoch).oneOf()
    enqueueAt(j, e, sign)
  }

  // Fair subset of Enqueue: a reserved revision has already been requested.
  // Ordinary source arrivals are external inputs and need not occur.
  action enqueueReserved(j: int): bool = all {
    job(j).replaces != 0,
    enqueueAt(j, state.epoch, row(j).sign)
  }

  def occupied(w: int): int =
    JOBS.filter(j => active(row(j)) and row(j).worker == w).size()

  pure def effectiveTicks(s: State, a: Row, w: int): int = {
    val ban = a.badhosts.get(w)
    if (ban.generation == s.workers.get(w).badhostGeneration) ban.ticks else 0
  }

  // Zero is a legacy Hello with no incarnation to fence.
  def mayClaimWith(j: int, d: int, w: int, incarnation: int): bool = {
    val a = row(j)
    val ban = a.badhosts.get(w)
    val cap = MAX_ATTEMPTS + (if (BUGS.contains("claim_no_attempt_cap")) 1 else 0)
    all {
      a.status == "scheduled", a.attempt < cap,
      worker(w).online, not(worker(w).draining), worker(w).route == d,
      incarnation == 0 or incarnation == worker(w).incarnation,
      occupied(w) < SLOTS.get(w),
      effectiveTicks(state, a, w) == 0 or (BUGS.contains("badhost_in_memory") and ban.replica != d)
    }
  }
  def mayClaim(j: int, d: int, w: int): bool = mayClaimWith(j, d, w, worker(w).incarnation)

  // PgBuildJobQueue::claim_matching / DispatchQueue::claim -> assign -> AssignJob.
  action claimAt(j: int, d: int, w: int): bool = {
    val a = job(j)
    val nextLease = state.sequence + 1
    val assigned = a.row.with("status", "dispatched").with("attempt", a.row.attempt + 1)
      .with("lastLease", nextLease).with("worker", w).with("session", worker(w).session)
      .with("claimedBadhostGeneration", worker(w).badhostGeneration)
      .with("leaseTicks", LEASE_TICKS).with("committed", "").with("cancel", "")
    val claimed = queued(a.with("row", assigned)
      .with("heartbeat", if (state.redis) HEARTBEAT_TICKS else 0),
      message("assign", token(assigned), ""))
    val updated = writeJob(state, j, claimed).with("sequence", nextLease)
    all {
      mayClaim(j, d, w),
      state' = updated.with("ghost", updated.ghost.with("badhostOk",
        updated.ghost.badhostOk and effectiveTicks(state, a.row, w) == 0))
    }
  }
  action claimFor(j: int): bool = {
    nondet w = WORKERS.filter(w => mayClaim(j, worker(w).route, w)).oneOf()
    claimAt(j, worker(w).route, w)
  }
  action Claim = {
    nondet j = JOBS.oneOf()
    claimFor(j)
  }

  // JobStarted -> PgBuildJobs::mark_started (live lease required).
  action startAt(j: int): bool = all {
    row(j).status == "dispatched", reporting(j), job(j).informed == "",
    state' = writeJob(state, j, job(j).with("row", row(j).with("status", "building")))
  }
  action Start = {
    nondet j = JOBS.oneOf()
    startAt(j)
  }

  // Heartbeat -> Redis set_heartbeat/set_route (OBSR-20). Only a live slot
  // report refreshes the effective TTL of this assignment, never a stale slot.
  action heartbeatAt(j: int): bool = all {
    state.redis, reporting(j), row(j).cancel == "", job(j).heartbeat < HEARTBEAT_TICKS,
    state' = writeJob(state, j, job(j).with("heartbeat", HEARTBEAT_TICKS))
  }
  action Heartbeat = {
    nondet j = JOBS.oneOf()
    heartbeatAt(j)
  }

  // Heartbeat -> PgBuildJobs::renew -> LeaseRenewed. A pending cancel goes in
  // the reply (OBSR-20), but does not push the cancellation deadline forward.
  action renewAt(j: int): bool = {
    val a = job(j)
    val mode = if (BUGS.contains("renew_drops_cancel")) "" else a.row.cancel
    val response = message("renew", token(a.row), mode)
    val nextRow = if (a.row.cancel == "") a.row.with("leaseTicks", LEASE_TICKS) else a.row
    val updated = writeJob(state, j, queued(a.with("row", nextRow), response))
    all {
      reporting(j), a.row.leaseTicks < LEASE_TICKS or a.row.cancel != "",
      not(a.messages.contains(response)),
      state' = updated.with("ghost", updated.ghost.with("renewOk",
        updated.ghost.renewOk and mode == a.row.cancel))
    }
  }
  action Renew = {
    nondet j = JOBS.oneOf()
    renewAt(j)
  }

  pure def cancelRank(mode: str): int =
    if (mode == "discard") 3 else if (mode == "kill") 2 else if (mode == "badhost") 1 else 0
  pure def strongerCancel(previous: str, proposed: str): str =
    if (cancelRank(proposed) > cancelRank(previous)) proposed else previous

  pure def requested(a: Job, mode: str): Job = {
    val selected = if (BUGS.contains("cancel_mode_overwrite")) mode
                   else strongerCancel(a.row.cancel, mode)
    val isActive = active(a.row)
    // An unchanged active cancellation does not emit a NOTIFY.
    if (isActive and selected == a.row.cancel) a
    else {
      val updated = a.with("row", a.row.with("cancel", selected))
      if (isActive) queued(updated, message("cancel", token(a.row), selected))
      else retired(updated, "cancelled")
    }
  }

  // PgBuildJobs::cancel + NOTIFY cancel:<id> -> CancelJob (OBSR-20).
  def mayCancel(j: int, e: int, mode: str): bool = all {
    e == state.epoch, CANCEL_MODES.contains(mode), cancellable(row(j)),
    requested(job(j), mode).row.cancel != row(j).cancel or not(active(row(j)))
  }
  action requestCancelAt(j: int, e: int, mode: str): bool = all {
    mayCancel(j, e, mode),
    state' = noteEpoch(writeJob(state, j, requested(job(j), mode)), e)
  }
  action RequestCancel = {
    nondet j = JOBS.oneOf()
    nondet mode = CANCEL_MODES.oneOf()
    nondet e = 1.to(state.epoch).oneOf()
    requestCancelAt(j, e, mode)
  }

  def maySupersede(old: int, replacement: int): bool = all {
    old != replacement, PKG_OF.get(old) == PKG_OF.get(replacement),
    cancellable(row(old)), not(job(old).superseded),
    row(replacement).status == "absent", job(replacement).replaces == 0,
    JOBS.forall(j => PKG_OF.get(j) != PKG_OF.get(old)
      or (job(j).replaces == 0 and (j == old or not(runnable(row(j))))))
  }

  // PgBuildJobs::cancel(Discard) + fenced create. Active discard is asynchronous:
  // reserve the replacement now, then Enqueue it once the runnable key is free.
  action supersedeAt(old: int, replacement: int, e: int, sign: bool): bool = {
    val previous = requested(job(old), "discard").with("superseded", true)
    val updated = noteEpoch(writeJob(state, old, previous), e)
    val successor = job(replacement)
    all {
      e == state.epoch, maySupersede(old, replacement),
      state' = if (active(previous.row)) updated.with("jobs",
        updated.jobs.set(replacement, successor.with("replaces", old)
          .with("row", successor.row.with("sign", sign))))
      else {
        val inserted = writeJob(updated, replacement, successor.with("row",
          successor.row.with("status", "scheduled").with("sign", sign)))
        inserted.with("ghost", inserted.ghost.with("lastEdge", updated.ghost.lastEdge))
      }
    }
  }
  action Supersede = {
    nondet old = JOBS.oneOf()
    nondet replacement = JOBS.filter(j => maySupersede(old, j)).oneOf()
    nondet sign = Bool.oneOf()
    nondet e = 1.to(state.epoch).oneOf()
    supersedeAt(old, replacement, e, sign)
  }

  // Drain -> no new claims; existing slots may still report and finish (OBSR-23).
  action drainAt(w: int): bool = all {
    worker(w).online, not(worker(w).draining),
    state' = state.with("workers", state.workers.setBy(w, x => x.with("draining", true)))
  }
  action Drain = {
    nondet w = WORKERS.oneOf()
    drainAt(w)
  }

  pure def outcomeAllowed(mode: str, outcome: str): bool =
    mode == "" or (mode == "kill" and outcome == "failed")
               or (mode == "badhost" and outcome == "badhost")

  // Worker CommitResult and JobFinished requests can be delayed past expiry,
  // requeue, or hand-over. Their PG effects occur on Deliver.
  def mayCommit(j: int, outcome: str): bool =
    reporting(j) and OUTCOMES.contains(outcome) and outcomeAllowed(job(j).informed, outcome)
      and not(job(j).messages.contains(message("commit", token(row(j)), outcome)))

  action commitAt(j: int, outcome: str): bool = {
    val a = job(j)
    val request = message("commit", token(a.row), outcome)
    all {
      mayCommit(j, outcome),
      state' = writeJob(state, j, queued(a, request))
    }
  }
  action commitFor(j: int): bool = {
    nondet outcome = OUTCOMES.filter(outcome => outcomeAllowed(job(j).informed, outcome)).oneOf()
    commitAt(j, outcome)
  }
  action Commit = {
    nondet j = JOBS.oneOf()
    commitFor(j)
  }

  action finishAt(j: int): bool = {
    val a = job(j)
    val request = message("finish", token(a.row), "")
    all {
      reporting(j), not(a.messages.contains(request)),
      state' = writeJob(state, j, queued(a, request))
    }
  }
  action Finish = {
    nondet j = JOBS.oneOf()
    finishAt(j)
  }

  // PgBuildJobs::commit_result. Same token and outcome stand for the same
  // manifest digest. AlreadyCommitted is read-only, including after expiry.
  pure def alreadyCommitted(a: Row, m: Message): bool =
    a.committed == m.payload and a.committed != "" and token(a) == m.token

  pure def applyCommit(s: State, j: int, a: Job, m: Message): State = {
    val matching = current(a.row, m.token)
    val live = lockLive(a.row, m.token)
    val accepted = (if (BUGS.contains("commit_no_lease")) matching else live)
      and outcomeAllowed(a.row.cancel, m.payload)
    if (alreadyCommitted(a.row, m) or not(accepted)) writeJob(s, j, a)
    else {
      val retry = m.payload == "badhost"
      val nextStatus = if (retry) "scheduled"
        else if (m.payload == "succeeded" and a.row.sign) "signing" else "finished"
      val nextJob = retired(a, nextStatus)
      val nextRow = nextJob.row.with("committed", m.payload).with("cancel", "")
      val ban = {
        ticks: BADHOST_TICKS,
        generation: a.row.claimedBadhostGeneration,
        replica: if (BUGS.contains("badhost_in_memory"))
          s.workers.get(m.token.worker).route else 0
      }
      val completed = nextJob.with("row", if (retry) nextRow.with("badhosts",
        nextRow.badhosts.set(m.token.worker, ban)) else nextRow)
      val updated = writeJob(s, j, completed)
      val cleared = a.row.claimedBadhostGeneration != s.workers.get(m.token.worker).badhostGeneration
      updated.with("ghost", updated.ghost
        .with("commitOk", updated.ghost.commitOk and live)
        .with("badhostOk", updated.ghost.badhostOk and
          (not(retry and cleared) or effectiveTicks(updated, completed.row, m.token.worker) == 0)))
    }
  }

  // The server classifies an accepted FAILED result inside the commit
  // transaction. The choice is nondeterministic: a worker only reports FAILED.
  pure def resourceQueued(r: Row): bool = r.status == "scheduled" and r.committed == "failed"
  pure def mayResourceRetry(a: Job, m: Message): bool = all {
    m.kind == "commit", m.payload == "failed", not(alreadyCommitted(a.row, m)),
    if (BUGS.contains("resource_retry_no_lease")) current(a.row, m.token) else lockLive(a.row, m.token),
    a.row.cancel == "" or BUGS.contains("resource_retry_ignores_cancel"),
    a.row.resourceRetries < RESOURCE_RETRIES or BUGS.contains("resource_retry_no_limit"),
    a.row.attempt < MAX_ATTEMPTS or BUGS.contains("resource_retry_at_attempt_cap")
  }
  pure def applyResourceRetry(s: State, j: int, a: Job, m: Message): State = {
    val live = lockLive(a.row, m.token)
    val waiting = retired(a, "scheduled")
    val nextRow = waiting.row.with("committed", m.payload).with("cancel", "")
      .with("resourceRetries", a.row.resourceRetries + 1)
    val updated = writeJob(s, j, waiting.with("row",
      if (BUGS.contains("resource_retry_writes_badhost")) nextRow.with("badhosts",
        nextRow.badhosts.set(m.token.worker,
          { ticks: BADHOST_TICKS, replica: 0, generation: s.workers.get(m.token.worker).badhostGeneration }))
      else nextRow))
    updated.with("ghost", updated.ghost.with("commitOk", updated.ghost.commitOk and live))
  }

  // JobFinished{committed=false} -> PgBuildJobs::release. A stale release
  // cannot clear a new assignment, even when both tokens are in flight.
  pure def applyFinish(a: Job, t: Token): Job =
    if (lockLive(a.row, t)) retired(a, if (a.row.cancel == "") "scheduled" else "cancelled")
    else a

  def delivered(j: int, m: Message, keep: bool): State = {
    val before = job(j)
    val a = if (keep) before else before.with("messages", take(before.messages, m))
    if (m.kind == "commit") applyCommit(state, j, a, m)
    else if (m.kind == "finish") writeJob(state, j, applyFinish(a, m.token))
    else if (not(lockLive(a.row, m.token) and owned(j))) writeJob(state, j, a)
    // A duplicate AssignJob is acknowledgement of the same reservation, not
    // another consumed slot, nor a way to clear a more recent cancellation.
    else if (m.kind == "assign") writeJob(state, j, a.with("accepted", true))
    else if (a.accepted) writeJob(state, j, a.with("informed",
      strongerCancel(a.informed, m.payload)))
    else writeJob(state, j, a)
  }

  // The same delivery handler handles normal, reordered and duplicate messages.
  action deliverAt(j: int, m: Message): bool = all {
    job(j).messages.contains(m),
    state' = delivered(j, m, false)
  }
  action deliverFor(j: int, kind: str): bool = {
    nondet m = job(j).messages.filter(m => m.kind == kind).oneOf()
    deliverAt(j, m)
  }
  action Deliver = {
    nondet j = JOBS.filter(j => job(j).messages.size() > 0).oneOf()
    nondet m = job(j).messages.oneOf()
    deliverAt(j, m)
  }
  action resourceRetryAt(j: int, m: Message, keep: bool): bool = {
    val before = job(j)
    val a = if (keep) before else before.with("messages", take(before.messages, m))
    val updated = applyResourceRetry(state, j, a, m)
    all {
      before.messages.contains(m), mayResourceRetry(before, m),
      not(keep) or faultAvailable("duplicate"),
      state' = if (keep) spend(updated, "duplicate") else updated
    }
  }
  action ResourceRetry = {
    nondet j = JOBS.oneOf()
    nondet m = job(j).messages.filter(m => mayResourceRetry(job(j), m)).oneOf()
    nondet keep = Bool.oneOf()
    resourceRetryAt(j, m, keep)
  }
  action dropAt(j: int, m: Message): bool = all {
    faultAvailable("loss"), job(j).messages.contains(m),
    state' = spend(writeJob(state, j, job(j).with("messages", take(job(j).messages, m))), "loss")
  }
  action DropMessage = {
    nondet j = JOBS.filter(j => job(j).messages.size() > 0).oneOf()
    nondet m = job(j).messages.oneOf()
    dropAt(j, m)
  }
  action duplicateAt(j: int, m: Message): bool = all {
    faultAvailable("duplicate"), job(j).messages.contains(m),
    state' = spend(delivered(j, m, true), "duplicate")
  }
  action DuplicateMessage = {
    nondet j = JOBS.filter(j => job(j).messages.size() > 0).oneOf()
    nondet m = job(j).messages.oneOf()
    duplicateAt(j, m)
  }

  pure def reapReady(a: Job, redis: bool): bool =
    active(a.row) and a.row.leaseTicks == 0 and (not(redis) or a.heartbeat == 0)

  // PgBuildJobQueue::requeue_expired. Redis absence falls back to the DB
  // deadline; only the current leader may write. The attempt-cap path uses
  // Reap followed by GiveUp so it needs no new durable transition.
  action reapAt(j: int, e: int): bool = all {
    reapReady(job(j), state.redis), e == state.epoch or BUGS.contains("reap_no_epoch"),
    state' = noteEpoch(writeJob(state, j, retired(job(j),
      if (row(j).cancel == "") "scheduled" else "cancelled")), e)
  }
  action reapFor(j: int): bool = reapAt(j, state.epoch)
  action Reap = {
    nondet j = JOBS.filter(j => reapReady(job(j), state.redis)).oneOf()
    nondet e = 1.to(state.epoch).oneOf()
    reapAt(j, e)
  }

  // PgBuildJobs::mark_failed(FailureStage::Scheduling).
  action giveUpAt(j: int, e: int): bool = all {
    e == state.epoch, row(j).status == "scheduled", row(j).attempt >= MAX_ATTEMPTS,
    state' = noteEpoch(writeJob(state, j, retired(job(j), "failed")), e)
  }
  action giveUpFor(j: int): bool = giveUpAt(j, state.epoch)
  action GiveUp = {
    nondet j = JOBS.oneOf()
    nondet e = 1.to(state.epoch).oneOf()
    giveUpAt(j, e)
  }

  // PgSignTaskQueue::complete / requeue_expired. One abstract settlement;
  // signer retries and publication consistency belong to M2.
  action signSettleAt(j: int): bool = all {
    row(j).status == "signing",
    state' = writeJob(state, j, retired(job(j), "finished"))
  }
  action SignSettle = {
    nondet j = JOBS.oneOf()
    signSettleAt(j)
  }

  // PgBuildJobs::claim_imports + mark_imported / mark_failed(Import).
  action importAt(j: int): bool = all {
    row(j).status == "finished",
    state' = writeJob(state, j, retired(job(j), "done"))
  }
  action Import = {
    nondet j = JOBS.oneOf()
    importAt(j)
  }
  action importFailAt(j: int): bool = all {
    row(j).status == "finished",
    state' = writeJob(state, j, retired(job(j), "failed"))
  }
  action ImportFail = {
    nondet j = JOBS.oneOf()
    importFailAt(j)
  }

  // Worker crash clears volatile slot state; stream loss alone retains it
  // for Hello{resume} (OBSR-20/23). Neither mutates a PG lease.
  action crashAt(w: int): bool = all {
    faultAvailable("crash"), worker(w).online,
    state' = spend(state
      .with("workers", state.workers.setBy(w, x => x.with("online", false).with("restarted", true)))
      .with("jobs", JOBS.mapBy(j =>
        if (active(row(j)) and row(j).worker == w)
        job(j).with("accepted", false).with("informed", "")
        else job(j))), "crash")
  }
  action WorkerCrash = {
    nondet w = WORKERS.filter(w => worker(w).online).oneOf()
    crashAt(w)
  }
  action sessionDropAt(w: int): bool = all {
    faultAvailable("session"), worker(w).online,
    state' = spend(state.with("workers", state.workers.setBy(w, x => x.with("online", false))), "session")
  }
  action SessionDrop = {
    nondet w = WORKERS.filter(w => worker(w).online).oneOf()
    sessionDropAt(w)
  }

  // Hello opens the new session; each ResumeJob invokes a separate fenced
  // PgBuildJobs::hand_over. The previous session's messages stay in flight.
  // An omitted incarnation never advances the durable generation or forgets
  // the last explicit incarnation. Reconnecting the same process does neither.
  action connectWithAt(w: int, d: int, explicit: bool): bool = all {
    not(worker(w).online), DISPATCHERS.contains(d),
    state' = state.with("workers", state.workers.setBy(w, x => {
      val change = if (explicit and x.restarted) 1 else 0
      x.with("online", true).with("route", d).with("session", x.session + 1)
        .with("restarted", x.restarted and not(explicit))
        .with("incarnation", x.incarnation + change)
        .with("badhostGeneration", x.badhostGeneration + change)
    }))
  }
  action connectAt(w: int, d: int): bool = connectWithAt(w, d, true)
  action connectFor(w: int): bool = {
    nondet d = DISPATCHERS.oneOf()
    nondet explicit = Bool.oneOf()
    connectWithAt(w, d, explicit)
  }
  // The admin operation affects only this worker and does not touch leases.
  action clearBadhostAt(w: int): bool = all {
    faultAvailable("clear"), WORKERS.contains(w),
    state' = spend(state.with("workers", state.workers.setBy(w, x =>
      x.with("badhostGeneration", x.badhostGeneration + 1))), "clear")
  }
  action ClearBadhost = {
    nondet w = WORKERS.oneOf()
    clearBadhostAt(w)
  }
  action resumeAt(j: int): bool = {
    val a = job(j)
    // The worker on inactive rows is irrelevant; avoid reading past the map.
    val w = if (active(a.row)) worker(a.row.worker)
            else { route: 0, session: 0, online: false, draining: false, restarted: false,
              incarnation: 0, badhostGeneration: 0 }
    val lease = if (BUGS.contains("handover_reuses_lease")) a.row.lastLease else state.sequence + 1
    all {
      a.accepted, lockLive(a.row, token(a.row)), a.row.cancel == "",
      w.online, a.row.session != w.session,
      state' = writeJob(state, j, a.with("row", a.row.with("session", w.session)
        .with("lastLease", lease).with("leaseTicks", LEASE_TICKS)))
        .with("sequence", lease)
    }
  }
  action Connect = {
    nondet w = WORKERS.filter(w => not(worker(w).online)).oneOf()
    connectFor(w)
  }
  action Reconnect = {
    nondet j = JOBS.oneOf()
    resumeAt(j)
  }

  // LeaderElector::acquire increments the epoch; an old caller can still
  // attempt its fenced transaction.
  action LeaderFailover = all {
    faultAvailable("leader"),
    state' = spend(state.with("epoch", state.epoch + 1), "leader")
  }

  // TestRedis stop/restart (OBSR-20); recovering does not recreate old keys.
  action RedisLoss = all {
    state.redis, faultAvailable("redis"),
    state' = spend(state.with("redis", false)
      .with("jobs", JOBS.mapBy(j => job(j).with("heartbeat", 0))), "redis")
  }
  action RedisRecover = all {
    not(state.redis),
    state' = state.with("redis", true)
  }

  pure def decayPenalty(p: Penalty): Penalty =
    if (p.ticks <= 1) NO_PENALTY else p.with("ticks", decay(p.ticks))
  pure def tickJob(a: Job): Job =
    a.with("heartbeat", decay(a.heartbeat)).with("row", a.row
      .with("leaseTicks", decay(a.row.leaseTicks))
      .with("badhosts", WORKERS.mapBy(w => decayPenalty(a.row.badhosts.get(w)))))

  // Countdown zero projects to obsr_db::testing::expire_build_job_lease.
  action Tick = {
    val nextJobs = JOBS.mapBy(j => tickJob(job(j)))
    all {
      state.jobs != nextJobs,
      state' = state.with("jobs", nextJobs)
    }
  }

  action Idle = state' = state
  action step = any {
    Enqueue, Claim, Start, Heartbeat, Renew, Commit, Finish, RequestCancel,
    Supersede, Drain, Deliver, ResourceRetry, DropMessage, DuplicateMessage, Reap, GiveUp,
    SignSettle, Import, ImportFail, WorkerCrash, SessionDrop, Connect,
    Reconnect, ClearBadhost, LeaderFailover, RedisLoss, RedisRecover, Tick, Idle
  }

  def knownTokens(j: int): Set[Token] =
    job(j).messages.map(m => m.token).union(if (active(row(j))) Set(token(row(j))) else Set())

  // D-S1: explicitly quantify the known tokens, including old in-flight tokens.
  invariant dS1 = state.ghost.issuanceOk and JOBS.forall(j =>
    knownTokens(j).filter(t => lockLive(row(j), t)).map(t => (t.attempt, t.lease)).size() <= 1)
  // D-S2: validate the pre-state of every fresh accepted commit, not replays.
  invariant dS2 = state.ghost.commitOk
  // D-S3: attempt cap and a monotonic high-water mark per job.
  invariant dS3 = state.ghost.monotone and
    JOBS.forall(j => row(j).attempt <= MAX_ATTEMPTS and row(j).lastLease <= state.sequence)
  // D-S4: superseded rows can only wait for cancellation or be cancelled,
  // never cycle back to the queue, reach the import queue, or become imported.
  invariant dS4 = JOBS.forall(j =>
    job(j).superseded implies (active(row(j)) or row(j).status == "cancelled"))
  // D-S5 and D-S6: check every durable transition and every fenced write.
  invariant dS5 = state.ghost.transitionOk
  invariant dS6 = state.ghost.epochOk
  // D-S7: a locally accepted job belongs to exactly one worker/slot.
  invariant dS7 = WORKERS.forall(w =>
    JOBS.filter(j => job(j).accepted and row(j).worker == w).size() <= SLOTS.get(w))
  // D-S8: active penalties fence the actual selected worker, independently
  // of dispatcher routing. An old-generation result cannot restore a ban.
  invariant dS8 = state.ghost.badhostOk
  // D-S9: a successful renew carries any persisted cancellation in the reply.
  invariant dS9 = state.ghost.renewOk
  // D-S10: a resource retry is bounded, leaves a claim available, and does not
  // penalize the worker that reported the failure.
  invariant dS10 = JOBS.forall(j => all {
    row(j).resourceRetries <= RESOURCE_RETRIES,
    resourceQueued(row(j)) implies all {
      row(j).resourceRetries > 0, row(j).attempt < MAX_ATTEMPTS,
      effectiveTicks(state, row(j), row(j).worker) == 0
    }
  })
  invariant reapWithoutRedis = JOBS.forall(j =>
    (not(state.redis) and active(row(j)) and row(j).leaseTicks == 0)
      implies reapReady(job(j), state.redis))
  invariant safety = all { dS1, dS2, dS3, dS4, dS5, dS6, dS7, dS8, dS9, dS10, reapWithoutRedis }

  observation oldAndCurrentTokens = JOBS.exists(j =>
    row(j).leaseTicks > 0 and active(row(j)) and knownTokens(j).size() > 1)
  observation cancelledWhileRedisDown = not(state.redis) and
    JOBS.exists(j => row(j).status == "cancelled" and row(j).attempt > 0)

  // An unrelated job cannot discharge a fairness obligation. A message kind
  // cannot starve another kind, and a successful claim may choose any worker.
  temporal fair = all {
    weakFair(Tick, state),
    WORKERS.forall(w => weakFair(connectFor(w), state)),
    JOBS.forall(j => all {
      weakFair(enqueueReserved(j), state),
      MESSAGE_KINDS.forall(kind => weakFair(deliverFor(j, kind), state)),
      weakFair(claimFor(j), state),
      weakFair(reapFor(j), state),
      weakFair(startAt(j), state),
      weakFair(any { commitFor(j), finishAt(j) }, state),
      weakFair(giveUpFor(j), state),
      weakFair(signSettleAt(j), state),
      weakFair(any { importAt(j), importFailAt(j) }, state),
      weakFair(resumeAt(j), state)
    })
  }
  temporal jobsProgress = JOBS.forall(j =>
    always((runnable(row(j)) and row(j).cancel == "") implies
      eventually(Set("finished", "done", "failed", "cancelled").contains(row(j).status)
        or job(j).superseded)))
  // D-L1 only: one worker eventually remains available for dispatch.
  // Slot use and per-job penalties are protocol state, not assumptions.
  def available(w: int): bool = worker(w).online and not(worker(w).draining)
  temporal stableCapacity = WORKERS.exists(w => eventually(always(available(w))))
  temporal dL1 = (fair and stableCapacity) implies jobsProgress
  // The countdown never extends after cancel; RedisLoss has no recovery premise.
  temporal dL2 = always(reapWithoutRedis) and (fair implies JOBS.forall(j =>
    always((row(j).status == "building" and row(j).cancel != "") implies
      eventually(row(j).status != "building"))))
  temporal dL3 = fair implies JOBS.forall(j =>
    always((active(row(j)) and row(j).leaseTicks == 0) implies eventually(not(active(row(j))))))
  temporal dL4 = fair implies JOBS.forall(j =>
    always((job(j).replaces != 0) implies eventually(row(j).status != "absent")))
  temporal liveness = all { dL1, dL2, dL3, dL4 }
}

module dispatch_tlc {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set()).*
}

module dispatch_sim {
  import dispatch_bounds.SIM
  import dispatch(BOUNDS = SIM, BUGS = Set()).*
}

module dispatch_export {
  import dispatch_schema.*
  type Table = { machine: str, states: Set[str], initial: Set[str], transitions: Set[(str, str)] }
  var transitionTable: Table
  action init = transitionTable' = {
    machine: "build_jobs", states: STATES, initial: INITIAL, transitions: TRANSITIONS
  }
  action step = transitionTable' = transitionTable
}

// Mutation runs sample subsets of real protocol actions, so the search can
// spend its budget on interleavings relevant to the particular broken guard.
module dispatch_bug_claim_no_attempt_cap {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("claim_no_attempt_cap")) as M
  action init = M::init
  action step = any { M::Enqueue, M::Claim, M::Tick, M::Reap, M::Idle }
  invariant safety = M::safety
}

module dispatch_bug_cancel_mode_overwrite {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("cancel_mode_overwrite")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::Supersede, M::RequestCancel, M::Commit, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_badhost_in_memory {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("badhost_in_memory")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::Commit, M::SessionDrop, M::Connect, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_renew_drops_cancel {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("renew_drops_cancel")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::RequestCancel, M::DropMessage, M::Renew, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_reap_no_epoch {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("reap_no_epoch")) as M
  action init = M::init
  action step = any { M::Enqueue, M::Claim, M::LeaderFailover, M::Tick, M::Reap, M::Idle }
  invariant safety = M::safety
}

module dispatch_bug_commit_no_lease {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("commit_no_lease")) as M
  action init = M::init
  action step = any { M::Enqueue, M::Claim, M::Deliver, M::Commit, M::Tick, M::Idle }
  invariant safety = M::safety
}

module dispatch_bug_handover_reuses_lease {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("handover_reuses_lease")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::SessionDrop, M::Connect, M::Reconnect, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_resource_retry_no_lease {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("resource_retry_no_lease")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::Commit, M::ResourceRetry, M::Tick, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_resource_retry_ignores_cancel {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("resource_retry_ignores_cancel")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::Commit, M::ResourceRetry, M::Supersede, M::RequestCancel, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_resource_retry_no_limit {
  import dispatch_bounds.HEAL
  import dispatch(BOUNDS = HEAL, BUGS = Set("resource_retry_no_limit")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::Commit, M::ResourceRetry, M::Tick, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_resource_retry_at_attempt_cap {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("resource_retry_at_attempt_cap")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::Commit, M::ResourceRetry, M::Tick, M::Reap, M::Idle
  }
  invariant safety = M::safety
}

module dispatch_bug_resource_retry_writes_badhost {
  import dispatch_bounds.TLC
  import dispatch(BOUNDS = TLC, BUGS = Set("resource_retry_writes_badhost")) as M
  action init = M::init
  action step = any {
    M::Enqueue, M::Claim, M::Deliver, M::Commit, M::ResourceRetry, M::Tick, M::Idle
  }
  invariant safety = M::safety
}
