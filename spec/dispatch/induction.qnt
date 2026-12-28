// Check the actual transition relation from representatives of each write's
// read set. History-independent predicates are checked before and after the
// step. The strengthening below is needed for induction (in particular, D-S4
// alone would admit a superseded row whose cancellation had been lost).
module dispatch_induction {
  import dispatch_bounds.HEAL from "./dispatch"
  import dispatch(BOUNDS = HEAL, BUGS = Set()) as M from "./dispatch"
  import progress_relation as P from "./progress_relation"

  var checked: bool
  var previous: M::State

  // Rank pays for all projected disturbances. A disconnect can leave a
  // Connect and a handover outstanding, Redis loss can leave a recovery.
  // Only one runnable job can hold a slot in the two-revision instance.
  pure def rank(s: M::State): int = {
    val f = s.faults
    val used = f.get("crash") + f.get("session") + f.get("leader")
      + f.get("redis") + f.get("loss") + f.get("duplicate") + f.get("clear")
    val resumes = M::JOBS.filter(j => {
      val a = s.jobs.get(j)
      if (M::active(a.row) and a.accepted) {
        val w = s.workers.get(a.row.worker)
        w.online and w.session != a.row.session
      } else false
    })
    3 * (HEAL.faults - used) + 2 * M::WORKERS.filter(w => not(s.workers.get(w).online)).size()
      + resumes.size() + (if (s.redis) 0 else 1)
      + M::WORKERS.filter(w => not(s.workers.get(w).draining)).size()
  }

  pure def project(s: M::State, j: int): P::Progress = {
    val a = s.jobs.get(j)
    val r = a.row
    val live = M::active(r) and r.leaseTicks > 0 and r.cancel == ""
    val report = if (live) {
      val w = s.workers.get(r.worker)
      a.accepted and w.online and w.session == r.session
    } else false
    val pending = live and a.messages.exists(m =>
      (m.kind == "commit" or m.kind == "finish") and m.token == M::token(r))
    val first = M::effectiveTicks(s, r, 1)
    val second = M::effectiveTicks(s, r, 2)
    val maximum = if (first > second) first else second
    {
      phase: r.status, attempt: r.attempt, lease: r.leaseTicks, heartbeat: a.heartbeat,
      penalty: if (M::runnable(r)) maximum else 0,
      cancel: M::active(r) and r.cancel != "", report: report, pending: pending,
      healed: M::resourceQueued(r),
      reserved: M::JOBS.exists(k => s.jobs.get(k).replaces == j),
      capacity: M::WORKERS.exists(w => s.workers.get(w).online and not(s.workers.get(w).draining)),
      redis: s.redis, changesLeft: P::initial.changesLeft
    }
  }

  // The abstract counter only guards a decrement at zero. Test the two
  // possible deltas and require every decrement to consume concrete rank.
  // Thus along a trace the abstract budget always dominates the rank.
  pure def refines(s: M::State, t: M::State): bool = all {
    rank(t) >= 0, rank(t) <= rank(s),
    M::JOBS.forall(j => {
      val a = project(s, j)
      val b = project(t, j)
      // Clearing the old row's reservation must correspond to inserting
      // the reserved row, not merely dropping the pointer.
      val inserted = (s.jobs.get(j).replaces != 0 and t.jobs.get(j).replaces == 0)
        implies b.phase == "scheduled"
      inserted and (a == b or P::allows(a, b) or (rank(t) < rank(s) and
        P::allows(a, b.with("changesLeft", a.changesLeft - 1))))
    })
  }

  // One runnable key: at most one active or scheduled row. Name the row
  // being updated j. The other row can block insertion but cannot enable a
  // write to j. Supersede is the only two-row write; its target is absent.
  // Inactive rows have neither a slot nor a live token. Include all states
  // below, including terminal rows on which delayed messages are harmless.
  pure def basis(j: int, a: M::Job, redis: bool): M::State =
    M::initialState.with("jobs", M::initialState.jobs.set(j, a))
      .with("redis", redis).with("epoch", 2).with("sequence", a.row.lastLease)

  // Equality to the current token, not the concrete counter values, decides
  // delivery. Include a different lease of the same attempt and an earlier
  // attempt. Extra pending messages cannot affect a delivery. Empty bags
  // cover the send guards; the full bag covers every payload and token.
  pure def deliveries(r: M::Row): Set[M::Message] = {
    val t = M::token(r)
    val tokens = Set(t, t.with("lease", 1), t.with("attempt", 0).with("lease", 1))
    tokens.map(tk => Set(
      M::message("assign", tk, ""), M::message("finish", tk, ""),
      M::message("commit", tk, "succeeded"), M::message("commit", tk, "failed"),
      M::message("commit", tk, "badhost"), M::message("cancel", tk, "discard"),
      M::message("cancel", tk, "kill"), M::message("cancel", tk, "badhost"),
      M::message("renew", tk, ""), M::message("renew", tk, "discard"),
      M::message("renew", tk, "kill"), M::message("renew", tk, "badhost")
    )).flatten()
  }

  // Only Claim increments attempt or reads a badhost penalty. The two
  // selections are independent, so test every worker against both cases.
  action inactive = {
    nondet j = M::JOBS.oneOf()
    nondet phase = Set("scheduled", "signing", "finished", "done", "failed", "cancelled").oneOf()
    nondet n = 0.to(M::MAX_ATTEMPTS).oneOf()
    nondet banned = M::WORKERS.powerset().oneOf()
    nondet redis = Bool.oneOf()
    val bans = M::WORKERS.mapBy(w =>
      {ticks: if (banned.contains(w)) M::BADHOST_TICKS else 0, replica: 0, generation: 0})
    val r = M::emptyJob.row.with("status", phase).with("attempt", n)
      .with("badhosts", bans).with("lastLease", 2)
    val a = M::emptyJob.with("row", r).with("messages", deliveries(r))
    M::state' = basis(j, a, redis)
  }

  // Full cancellation lattice, both commit destinations and the three
  // countdown values. Acceptance, session mismatch and heartbeat affect
  // which steps are enabled, not the token comparison or the write itself.
  // The hand-over case is separate so that stale sessions are exercised.
  action running = {
    nondet j = M::JOBS.oneOf()
    nondet w = M::WORKERS.oneOf()
    nondet phase = Set("dispatched", "building").oneOf()
    nondet cancel = Set("", "kill", "badhost", "discard").oneOf()
    nondet ttl = 0.to(M::LEASE_TICKS).oneOf()
    nondet redis = Bool.oneOf()
    nondet sign = Bool.oneOf()
    nondet retries = 0.to(M::RESOURCE_RETRIES).oneOf()
    nondet attempt = 1.to(M::MAX_ATTEMPTS).oneOf()
    nondet kind = Set("receive", "accepted", "send", "resume").oneOf()
    val r = M::emptyJob.row.with("status", phase).with("attempt", attempt)
      .with("lastLease", 2).with("worker", w).with("session", if (kind == "resume") 0 else 1)
      .with("cancel", cancel).with("sign", sign).with("leaseTicks", ttl)
      .with("resourceRetries", retries)
    val a = M::emptyJob.with("row", r).with("accepted", kind != "receive")
      .with("messages", if (kind == "receive" or kind == "accepted") deliveries(r) else Set())
      .with("heartbeat", if (redis and kind == "accepted") M::HEARTBEAT_TICKS else 0)
      .with("superseded", cancel == "discard" and kind != "send")
    M::state' = basis(j, a, redis)
  }

  // A resource retry keeps its committed token, so a replay must stay a no-op.
  action healed = {
    nondet j = M::JOBS.oneOf()
    nondet w = M::WORKERS.oneOf()
    nondet n = 1.to(M::MAX_ATTEMPTS - 1).oneOf()
    nondet banned = M::WORKERS.exclude(Set(w)).powerset().oneOf()
    nondet redis = Bool.oneOf()
    val bans = M::WORKERS.mapBy(x =>
      {ticks: if (banned.contains(x)) M::BADHOST_TICKS else 0, replica: 0, generation: 0})
    val r = M::emptyJob.row.with("status", "scheduled").with("attempt", n).with("worker", w)
      .with("committed", "failed").with("resourceRetries", M::RESOURCE_RETRIES)
      .with("badhosts", bans).with("lastLease", 2)
    M::state' = basis(j, M::emptyJob.with("row", r).with("messages", deliveries(r)), redis)
  }

  // A generation advance need not touch the job row. Cover both an
  // ineffective persisted ban and a live assignment claimed before the clear.
  action cleared = {
    nondet j = M::JOBS.oneOf()
    nondet w = M::WORKERS.oneOf()
    nondet phase = Set("scheduled", "building").oneOf()
    val active = phase == "building"
    val ban = M::NO_PENALTY.with("ticks", M::BADHOST_TICKS)
    val r = M::emptyJob.row.with("status", phase).with("attempt", 1)
      .with("lastLease", 2).with("worker", w)
      .with("session", if (active) 1 else 0).with("leaseTicks", if (active) M::LEASE_TICKS else 0)
      .with("badhosts", M::WORKERS.mapBy(_ => ban))
    val a = M::emptyJob.with("row", r)
      .with("messages", if (active) Set(M::message("commit", M::token(r), "badhost")) else Set())
    val s = basis(j, a, true)
    M::state' = s.with("workers", s.workers.setBy(w, worker => worker.with("badhostGeneration", 1)))
  }

  // Exercise the unique-key exclusion itself, including when the other
  // revision is reserved. In the other representatives omitting such a
  // reservation only enables more actions.
  action reserved = {
    nondet j = M::JOBS.oneOf()
    nondet k = M::JOBS.exclude(Set(j)).oneOf()
    val old = M::emptyJob.with("superseded", true)
      .with("row", M::emptyJob.row.with("status", "cancelled").with("cancel", "discard"))
    val s = basis(j, old, true)
    M::state' = s.with("jobs", s.jobs.set(k, M::emptyJob.with("replaces", j)))
  }
  // Exercise non-default worker availability, session routes and fault
  // histories through real paths as well as checking each write in isolation.
  action traceInit = all { checked' = false, previous' = M::initialState, M::state' = M::initialState }
  action traceStep = all { previous' = M::state, M::step, checked' = true }
  action init = all {
    checked' = false, previous' = M::initialState,
    any { M::init, inactive, running, healed, cleared, reserved }
  }
  action step = all { not(checked), traceStep }

  invariant shape = all {
    M::WORKERS == Set(1, 2), P::claimWitness,
    M::JOBS.filter(j => M::runnable(M::row(j))).size() <= 1,
    M::JOBS.forall(j => all {
      M::job(j).accepted implies M::active(M::row(j)),
      M::job(j).replaces != 0 implies (M::row(j).status == "absent" and
        M::job(M::job(j).replaces).superseded),
      (M::job(j).superseded and M::active(M::row(j))) implies M::row(j).cancel == "discard"
    })
  }
  invariant mapping = if (checked) refines(previous, M::state)
    else M::JOBS.forall(j => project(M::initialState, j) == P::initial)
      and rank(M::initialState) == P::initial.changesLeft
  invariant safety = M::safety and shape and mapping
  observation handover = checked and M::JOBS.exists(j => {
    val old = previous.jobs.get(j).row
    M::active(old) and M::active(M::row(j)) and M::job(j).accepted
      and old.attempt == M::row(j).attempt and old.session != M::row(j).session
      and old.lastLease < M::row(j).lastLease
  })
  observation resourceRequeued = checked and M::JOBS.exists(j =>
    M::active(previous.jobs.get(j).row) and M::resourceQueued(M::row(j)))
  observation discarded = checked and M::JOBS.exists(j => M::job(j).superseded and
    M::row(j).status == "cancelled")
}
