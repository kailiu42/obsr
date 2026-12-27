module yocto_bounds {
  type Config = { packages: int, contexts: int, faults: int, attempts: int, maxRounds: int, maxWaves: int, modes: Set[str] }
  pure val TLC: Config = { packages: 2, contexts: 2, faults: 2, attempts: 2, maxRounds: 3, maxWaves: 2, modes: Set("batch", "precise") }
  pure val SIM: Config = { packages: 3, contexts: 3, faults: 4, attempts: 2, maxRounds: 3, maxWaves: 2, modes: Set("batch", "precise") }
}

module yocto_core {
  import yocto_bounds.Config
  import build_jobs.* from "../common/build_jobs"
  export yocto_bounds.Config
  export build_jobs.*

  type Plan = { generation: int, context: int, expected: int -> int, settledAt: int, dispatched: bool }
  type Planner = { id: int, status: str, attempt: int, crashed: bool, snapshot: Plan }
  type Output = { actual: int, outcome: str, exceptional: bool }
  type Result = { actual: int, outcome: str, exceptional: bool, job: int, attempt: int, lastSuccess: int }
  type Job = {
    id: int, mode: str, generation: int, context: int, epoch: int, attempt: int,
    units: Set[int], expected: int -> int, status: str, settled: bool,
    applied: Set[int], built: int -> Output, crashed: bool,
  }
  // A finished job is its durable CommitResult message. Replays consult the
  // settlement watermark; only the latest settlement retains row contents.
  // The audit records summarize comparisons at the actual write boundaries.
  type Audit = {
    fenced: bool, monotone: bool, successProven: bool, once: bool, completeImport: bool, edges: bool, held: bool,
  }
  type State = {
    context: int, pending: bool, epoch: int, planner: Planner, nextPlanner: int, plan: Plan, previousPlan: Plan,
    jobs: int -> Job, lastSettled: Job, nextJob: int, settleSeq: int, results: int -> Result,
    batchRounds: int -> int, preciseWaves: int -> int,
    failures: Set[int], equivalent: Set[int], broken: int, merged: Set[(int, int)], faults: int,
    audit: Audit, blockedBefore: Set[int], observed: Set[str],
  }
  type Event = { kind: str, job: int, arg: int }
  pure def ev(kind: str, job: int, arg: int): Event = { kind: kind, job: job, arg: arg }
  pure def act(kind: str): Event = ev(kind, 0, 0)
  pure def at(kind: str, arg: int): Event = ev(kind, 0, arg)
  pure def jobEv(kind: str, job: int): Event = ev(kind, job, 0)

  pure val noSignature = 0
  pure val noPlan: Plan = { generation: 0, context: 0, expected: Map(), settledAt: 0, dispatched: false }
  pure val noPlanner: Planner = { id: 0, status: "succeeded", attempt: 0, crashed: false, snapshot: noPlan }
  pure val noResult: Result = {
    actual: noSignature, outcome: "none", exceptional: false, job: 0, attempt: 0, lastSuccess: noSignature,
  }
  pure val noJob: Job = {
    id: 0, mode: "none", generation: 0, context: 0, epoch: 0, attempt: 0,
    units: Set(), expected: Map(), status: "none", settled: false, applied: Set(), built: Map(), crashed: false,
  }
  pure val activeStates = Set("scheduled", "dispatched", "building", "signing", "finished")
  pure val runnableStates = Set("scheduled", "dispatched", "building")
  pure val finalPackages = Set("succeeded", "failed", "blocked")
  pure val PLAN_STATES = Set("pending", "running", "succeeded", "failed", "cancelled")
  pure val PLAN_INITIAL = Set("pending")
  pure val PLAN_TRANSITIONS = Set(
    ("pending", "running"), ("running", "pending"), ("running", "succeeded"),
    ("running", "failed"), ("running", "cancelled")
  )
  pure def units(c: Config): Set[int] = 1.to(c.packages)
  // The library is a prerequisite of both dependents; package 4 is another root.
  pure def deps(p: int): Set[int] = if (p == 1 or p == 4) Set() else Set(1)
  pure def initial(c: Config, failures: Set[int], equivalent: Set[int], broken: int): State = {
    context: 1, pending: true, epoch: 1, planner: noPlanner, nextPlanner: 1, plan: noPlan, previousPlan: noPlan,
    jobs: Map(), lastSettled: noJob, nextJob: 1, settleSeq: 0,
    results: units(c).mapBy(_ => noResult), batchRounds: 1.to(c.contexts).mapBy(_ => 0),
    preciseWaves: 1.to(c.contexts).mapBy(_ => 0),
    failures: failures, equivalent: equivalent,
    broken: broken, merged: Set(), faults: 0,
    audit: { fenced: true, monotone: true, successProven: true, once: true, completeImport: true, edges: true, held: true },
    blockedBefore: Set(), observed: Set(),
  }

  // Own input of the library changes on each commit; the other inputs are
  // fixed. Dependency unihash, not the dependency's source, changes their
  // taskhash. A merge points to the predecessor and never changes again.
  pure def canonical(x: State, context: int, p: int): int =
    if (context == 3 and x.merged.contains((3, p)))
      if (x.merged.contains((2, p))) 1 else 2
    else if (context == 2 and x.merged.contains((2, p))) 1 else context
  pure def signatureOf(x: State, context: int, p: int): int =
    if (p == 1) context else canonical(x, context, 1)
  pure def expected(x: State, p: int): int =
    if (x.plan.generation == 0) noSignature else x.plan.expected.get(p)
  pure def planBroken(x: State): bool = x.plan.context != 0 and x.plan.context == x.broken
  pure def intrinsic(x: State, p: int, sig: int): bool = sig == 1 and x.failures.contains(p)
  pure def ownStatus(x: State, p: int, bug: str): str = {
    val r = x.results.get(p)
    val sig = expected(x, p)
    if (sig == noSignature) "scheduled"
    else if (r.actual == sig and r.outcome == "failed") "failed"
    else if (r.lastSuccess == sig) "succeeded"
    else if (bug == "blocked_is_sticky" and r.outcome == "blocked") "blocked"
    else "scheduled"
  }
  pure def pendingJob(x: State, p: int): Job = {
    val owners = x.jobs.keys().filter(i => x.jobs.get(i).units.contains(p))
    if (owners.size() == 0) noJob
    else x.jobs.get(owners.fold(x.nextJob, (i, k) => if (i < k) i else k))
  }
  pure def classifyIn(x: State, p: int, bug: str): str = {
    val j = pendingJob(x, p)
    val own = ownStatus(x, p, bug)
    if (planBroken(x)) "broken"
    else if (j.status == "scheduled") "scheduled"
    else if (j.status == "dispatched" or j.status == "building") "building"
    else if (j.id != 0) "finished"
    else if (deps(p).exists(d => ownStatus(x, d, bug) != "succeeded")) "blocked"
    else if (own == "scheduled" and x.results.get(p).actual != noSignature and not(x.plan.dispatched)) "finished"
    else own
  }
  pure def referenceIn(x: State, p: int): str =
    if (x.broken == x.context) "broken"
    else if (deps(p).exists(d => intrinsic(x, d, signatureOf(x, x.context, d)))) "blocked"
    else if (intrinsic(x, p, signatureOf(x, x.context, p))) "failed"
    else "succeeded"
  pure def actionables(x: State, c: Config, bug: str): Set[int] =
    if (x.plan.generation == 0 or planBroken(x)) Set()
    else units(c).filter(p => {
      val own = ownStatus(x, p, bug)
      (own == "scheduled" or (own == "failed" and bug == "failure_not_held")) and
        deps(p).forall(d => ownStatus(x, d, bug) != "failed")
    })
  pure def readyUnits(x: State, c: Config, bug: str): Set[int] =
    actionables(x, c, bug).filter(p => deps(p).forall(d => ownStatus(x, d, bug) == "succeeded"))
  pure def batchLimit(x: State, c: Config): bool =
    if (x.plan.context == 0) false else x.batchRounds.get(x.plan.context) >= c.maxRounds
  pure def nonconverging(x: State, c: Config, bug: str, p: int): bool =
    c.modes.contains("batch") and batchLimit(x, c) and actionables(x, c, bug).contains(p)
  pure def plannerActive(x: State): bool = x.planner.attempt != 0
  pure def queueReady(x: State): bool =
    x.plan.generation > 0 and x.plan.settledAt == x.settleSeq and not(x.plan.dispatched)
  pure def quietIn(x: State, c: Config, bug: str): bool =
    not(x.pending or plannerActive(x)) and x.jobs.keys().size() == 0 and
      (not(queueReady(x)) or actionables(x, c, bug).size() == 0 or
        (c.modes.contains("batch") and batchLimit(x, c)))

  pure def request(x: State, bug: str): State =
    if (bug == "coalesce_into_running" and x.planner.status == "running") x
    else x.with("pending", true)
  pure def spend(x: State): State = x.with("faults", x.faults + 1)
  pure def observe(x: State, tag: str, on: bool): State =
    if (on) x.with("observed", x.observed.union(Set(tag))) else x
  pure def fenced(x: State, valid: bool): State =
    x.with("audit", x.audit.with("fenced", x.audit.fenced and valid))
  pure def planMove(x: State, old: str, p: Planner): State =
    { ...x, planner: p, audit: x.audit.with("edges", x.audit.edges and PLAN_TRANSITIONS.contains((old, p.status))) }
  pure def move(x: State, j: Job, k: Job): State = {
    val ok = j.status == k.status or TRANSITIONS.contains((j.status, k.status))
    { ...x, jobs: x.jobs.set(j.id, k), audit: x.audit.with("edges", x.audit.edges and ok) }
  }
  pure def retainJobs(x: State, j: Job): int -> Job =
    x.jobs.keys().exclude(Set(j.id)).mapBy(i => x.jobs.get(i))
  pure def chooseJob(x: State, id: int): Job =
    if (x.jobs.keys().contains(id)) x.jobs.get(id)
    else if (id == x.lastSettled.id) x.lastSettled else noJob

  // A retained historical success need not match this row's latest result.
  // Check the evidence when a new success is recorded, not when it is read.
  pure def provesSuccess(before: Result, after: Result, planned: int): bool =
    after.lastSuccess == before.lastSuccess or
      (after.outcome == "succeeded" and after.lastSuccess == after.actual and after.actual == planned)

  pure def install(x: State, p: Plan, epoch: int, bug: str): State = {
    val cutoff = x.plan.generation > 0 and p.expected.keys().exists(i =>
      p.expected.get(i) != x.plan.expected.get(i) and x.results.get(i).lastSuccess == p.expected.get(i))
    val rs = x.results.keys().mapBy(i => {
      val r = x.results.get(i)
      val sig = p.expected.get(i)
      if (r.outcome == "succeeded" and (r.actual == sig or bug == "confirm_mismatched_signature"))
        r.with("lastSuccess", sig)
      else r
    })
    val installed = { ...x, plan: p, planner: noPlanner,
      previousPlan: if (bug == "ingest_out_of_order") x.plan else noPlan,
      results: rs,
      audit: { ...x.audit,
        monotone: x.audit.monotone and p.generation >= x.plan.generation and p.context >= x.plan.context,
        successProven: x.audit.successProven and rs.keys().forall(i =>
          provesSuccess(x.results.get(i), rs.get(i), p.expected.get(i))),
      },
    }
    fenced(observe(installed, "cut", cutoff), epoch == x.epoch)
  }
  pure def newJob(x: State, id: int, members: Set[int], mode: str): Job = {
    ...noJob, id: id, mode: mode, generation: x.plan.generation, context: x.plan.context,
    epoch: x.epoch, units: members, expected: members.mapBy(p => expected(x, p)), status: "scheduled",
  }
  pure def enqueue(x: State, members: Set[int], mode: str, c: Config): State = {
    // Package IDs fix deterministic allocation within an atomic wave.
    val jobs = x.jobs
    val nextId = x.nextJob
    val created = if (mode == "batch") jobs.put(nextId, newJob(x, nextId, members, mode))
      else members.fold(jobs, (js, p) => {
        val id = nextId + members.filter(q => q < p).size()
        js.put(id, newJob(x, id, Set(p), mode))
      })
    val noHeld = members.forall(p => ownStatus(x, p, "none") != "failed")
    observe({ ...x, jobs: created,
      nextJob: nextId + (if (mode == "batch") 1 else members.size()),
      batchRounds: if (mode == "batch") x.batchRounds.set(x.plan.context, x.batchRounds.get(x.plan.context) + 1)
        else x.batchRounds,
      preciseWaves: if (mode == "precise" and c.modes.contains("batch"))
        x.preciseWaves.set(x.plan.context, x.preciseWaves.get(x.plan.context) + 1) else x.preciseWaves,
      plan: x.plan.with("dispatched", true), audit: x.audit.with("held", x.audit.held and noHeld),
    }, "switch", x.lastSettled.mode == "precise" and mode == "batch")
  }
  // Batch can be chosen early for reasons abstracted away here (global
  // config, root count, or a replan without progress). It is sticky within
  // the cycle. The precise-only reference run does not use hybrid budgets.
  pure def canEnqueue(x: State, mode: str, c: Config, bug: str): bool =
    c.modes.contains(mode) and queueReady(x) and
      (if (mode == "batch") not(batchLimit(x, c))
       else not(c.modes.contains("batch")) or
         (x.batchRounds.get(x.plan.context) == 0 and x.preciseWaves.get(x.plan.context) < c.maxWaves)) and (
      x.jobs.keys().size() == 0 or
      (bug == "runnable_key_only" and mode == "batch" and x.jobs.keys().forall(i =>
        x.jobs.get(i).mode == "batch" and not(runnableStates.contains(x.jobs.get(i).status)))) or
      (bug == "mixed_modes" and x.jobs.keys().forall(i => x.jobs.get(i).mode != mode)))
  pure def output(x: State, j: Job, p: int, transient: bool): Output = {
    val sig = signatureOf(x, j.context, p)
    val blocked = deps(p).exists(d => j.built.keys().contains(d) and j.built.get(d).outcome != "succeeded")
    val reuse = x.results.get(p).lastSuccess == sig
    { actual: sig, outcome:
      if (transient) "failed" else if (blocked) "blocked"
      else if (not(reuse) and intrinsic(x, p, sig)) "failed" else "succeeded",
      exceptional: transient,
    }
  }
  pure def build(x: State, j: Job, p: int, transient: bool): State = {
    val out = output(x, j, p, transient)
    val k = { ...j, status: "building", built: j.built.put(p, out) }
    val recovered = x.blockedBefore.contains(p) and out.outcome == "succeeded" and x.results.get(p).lastSuccess != out.actual
    val cut = p != 1 and out.outcome == "succeeded" and j.expected.get(p) != out.actual and x.results.get(p).lastSuccess == out.actual
    observe(observe(move(x, j, k), "recover", recovered), "cut", cut)
  }
  pure def accepts(x: State, j: Job, p: int, out: Output): bool =
    j.generation == x.plan.generation or out.actual == expected(x, p)
  pure def writeResult(x: State, j: Job, p: int, r: Result, out: Output, bug: str): Result = {
    // A blocked marker is not a hold. If the blocker has vanished (or is
    // not a durable failure), use the expected signature to stop retrying.
    val hasFailedDep = deps(p).exists(d =>
      if (j.built.keys().contains(d)) {
        val dep = j.built.get(d)
        dep.outcome == "failed" and dep.actual == expected(x, d) and accepts(x, j, d, dep)
      } else ownStatus(x, d, "none") == "failed")
    val orphan = out.outcome == "blocked" and not(hasFailedDep)
    {
      actual: if (orphan) j.expected.get(p) else out.actual,
      outcome: if (orphan) "failed" else out.outcome,
      exceptional: out.exceptional or orphan or (out.outcome == "blocked" and deps(p).exists(d =>
        j.built.keys().contains(d) and j.built.get(d).exceptional)),
      job: j.id, attempt: j.attempt,
      lastSuccess: if (out.outcome == "succeeded" and (out.actual == expected(x, p) or bug == "success_on_mismatch"))
        expected(x, p)
      else r.lastSuccess,
    }
  }
  pure def settlement(x: State, j: Job, amounts: int -> Output, written: Set[int], done: bool, bug: str): State = {
    val chosen = written.filter(p => j.id >= x.results.get(p).job and
      (accepts(x, j, p, amounts.get(p)) or bug == "adopt_old_plan"))
    val admissible = chosen.forall(p => accepts(x, j, p, amounts.get(p)) and j.id >= x.results.get(p).job)
    val rs = x.results.keys().mapBy(p => {
      val r = x.results.get(p)
      if (chosen.contains(p) and not(bug == "omit_result_row" and p == 2))
        writeResult(x, j, p, r, amounts.get(p), bug)
      else r
    })
    // Derive the required writes from the committed job, not from the
    // importer-supplied coverage or its selection of rows.
    val complete = not(done) or x.results.keys().forall(p => {
      val before = x.results.get(p)
      val after = rs.get(p)
      if (j.units.contains(p) and j.id >= before.job and
        (j.generation == x.plan.generation or j.built.get(p).actual == expected(x, p)))
        after.job == j.id and after.attempt == j.attempt
      else after == before
    })
    val finished = if (done) j.with("status", "done") else j
    val audit = { ...x.audit,
      monotone: x.audit.monotone and admissible,
      successProven: x.audit.successProven and rs.keys().forall(p =>
        provesSuccess(x.results.get(p), rs.get(p), expected(x, p))),
      once: x.audit.once and not(j.settled),
      completeImport: x.audit.completeImport and complete,
      edges: x.audit.edges and (j.status == finished.status or TRANSITIONS.contains((j.status, finished.status))),
    }
    val settled = { ...x, jobs: retainJobs(x, j),
      lastSettled: { ...finished, settled: true, applied: if (done) written else Set() },
      settleSeq: x.settleSeq + 1, results: rs, audit: audit,
      blockedBefore: x.blockedBefore.union(rs.keys().filter(p => deps(p).exists(d =>
        rs.get(d).outcome == "failed" and rs.get(d).actual == expected(x, d)))),
    }
    val old = done and j.generation != x.plan.generation
    request(observe(observe(settled, "adopt", old and chosen.size() > 0),
      "reject", old and chosen != written), bug)
  }

  pure def can(x: State, e: Event, c: Config, bug: str): bool = {
    val j = chooseJob(x, e.job)
    val a = e.arg
    val p = x.planner
    val fault = x.faults < c.faults
    val live = j.id != 0 and not(j.settled)
    val building = live and j.status == "building" and not(j.crashed)
    val canBuild = live and Set("building", "dispatched").contains(j.status) and not(j.crashed) and
      j.units.contains(a) and not(j.built.keys().contains(a)) and
      deps(a).intersect(j.units).subseteq(j.built.keys())
    val epoch = a == x.epoch or (a > 0 and a < x.epoch and bug == "ingest_stale_epoch")
    if (e.kind == "StartPlan") (x.pending and not(plannerActive(x))) or Set("pending", "cancelled").contains(p.status)
    else if (e.kind == "CommitPlan") p.status == "running" and not(p.crashed) and (
      (e.job == p.id and (a == p.attempt or (a > 0 and a < p.attempt and bug == "plan_stale_attempt"))) or
      (e.job > 0 and e.job < p.id and a == p.attempt and bug == "plan_stale_task"))
    else if (e.kind == "ReapPlan") p.status == "running" and p.crashed
    else if (e.kind == "IngestPlan") plannerActive(x) and Set("succeeded", "failed").contains(p.status) and epoch
    else if (e.kind == "ReplayPlan") x.plan.generation > 1 and a == x.epoch
    else if (e.kind == "EnqueueBatch") epoch and canEnqueue(x, "batch", c, bug) and actionables(x, c, bug).size() > 0
    else if (e.kind == "EnqueueWave") epoch and canEnqueue(x, "precise", c, bug) and readyUnits(x, c, bug).size() > 0
    else if (e.kind == "Claim") live and j.status == "scheduled" and j.attempt < c.attempts
    else if (e.kind == "BuildUnit") canBuild
    else if (e.kind == "BeginSigning") building and j.built.keys() == j.units
    else if (e.kind == "Commit") live and Set("building", "signing").contains(j.status) and not(j.crashed) and
      j.built.keys() == j.units and (a == j.attempt or (a > 0 and a < j.attempt and bug == "commit_stale_attempt"))
    else if (e.kind == "DuplicateCommit") j.id != 0 and Set("finished", "done").contains(j.status) and a == j.attempt
    else if (e.kind == "Import") j.id != 0 and Set("finished", "done").contains(j.status) and a == j.attempt
    else if (e.kind == "ImportInvalid") fault and live and j.status == "finished" and a == j.attempt
    else if (e.kind == "SettleLost") live and epoch and (Set("cancelled", "failed").contains(j.status)
      or (j.status == "scheduled" and j.attempt == c.attempts))
    else if (e.kind == "WorkerCrash") fault and live and Set("dispatched", "building", "signing").contains(j.status) and not(j.crashed)
    else if (e.kind == "Reap") live and j.crashed and Set("dispatched", "building").contains(j.status) and j.attempt < c.attempts
    else if (e.kind == "BadHost") fault and building and j.attempt == a
    else if (e.kind == "ResourceRetry") fault and building and j.attempt < c.attempts and j.attempt == a
    else if (e.kind == "GiveUp") live and j.crashed and (j.status == "signing" or j.attempt == c.attempts)
    else if (e.kind == "Cancel") fault and live and activeStates.contains(j.status)
    else if (e.kind == "TransientFail") fault and canBuild
    else if (e.kind == "NewCommit") x.context < c.contexts
    else if (e.kind == "UnihashChange") a == 1 and x.equivalent.contains(a) and
      x.context > 1 and not(x.merged.contains((x.context, a))) and x.jobs.keys().exists(i => {
        val job = x.jobs.get(i)
        job.context == x.context and Set("building", "signing").contains(job.status) and
          job.built.keys().contains(a) and job.built.get(a).outcome == "succeeded" and not(job.crashed)
      })
    else if (e.kind == "PlannerCrash") fault and p.status == "running" and not(p.crashed)
    else if (e.kind == "LeaderFailover") fault
    else if (e.kind == "Retry") fault and units(c).contains(a) and ownStatus(x, a, "none") == "failed" and
      not(planBroken(x)) and pendingJob(x, a).id == 0
    else if (e.kind == "Reopen") j.id != 0 and j.status == "done"
    else e.kind == "Idle"
  }

  pure def advance(x: State, e: Event, c: Config, bug: str): State = {
    val j = chooseJob(x, e.job)
    val a = e.arg
    val p = x.planner
    if (e.kind == "StartPlan") {
      // Attempt numbers restart for a new task, even after exhaustion
      // without a new ingested plan. The task ID must not restart too.
      val retry = p.status == "pending"
      val id = if (retry) p.id else x.nextPlanner
      val snapshot = { generation: x.plan.generation + 1, context: x.context,
        expected: units(c).mapBy(i => signatureOf(x, x.context, i)), settledAt: x.settleSeq, dispatched: false }
      planMove({ ...x, pending: false, nextPlanner: if (retry) x.nextPlanner else x.nextPlanner + 1 }, "pending",
        { id: id, status: "running", attempt: p.attempt + 1, crashed: false, snapshot: snapshot })
    }
    else if (e.kind == "CommitPlan") fenced(planMove(x, p.status, p.with("status",
      if (p.snapshot.context == x.broken) "failed" else "succeeded")), e.job == p.id and a == p.attempt)
    else if (e.kind == "ReapPlan") {
      if (p.attempt < c.attempts) planMove(x, p.status, p.with("status", "pending"))
      else planMove(x.with("pending", true), p.status, noPlanner.with("status", "cancelled"))
    }
    else if (e.kind == "IngestPlan") install(x, p.snapshot, a, bug)
    else if (e.kind == "ReplayPlan" and bug == "ingest_out_of_order") install(x, x.previousPlan, a, bug)
    else if (e.kind == "EnqueueBatch") fenced(enqueue(x, actionables(x, c, bug), "batch", c), a == x.epoch)
    else if (e.kind == "EnqueueWave") fenced(enqueue(x, readyUnits(x, c, bug), "precise", c), a == x.epoch)
    else if (e.kind == "Claim") move(x, j, { ...j, attempt: j.attempt + 1, status: "dispatched" })
    else if (e.kind == "BuildUnit") build(x, j, a, false)
    else if (e.kind == "BeginSigning") move(x, j, j.with("status", "signing"))
    else if (e.kind == "Commit") fenced(move(x, j, { ...j, status: "finished", attempt: a }), a == j.attempt)
    else if (e.kind == "Import" and (not(j.settled) or bug == "reimport_appends")) {
      val foreign = units(c).exclude(j.units)
      val amounts = if (bug == "foreign_unit") foreign.fold(j.built, (m, u) => m.put(u, output(x, j, u, false))) else j.built
      val written = if (bug == "split_import") amounts.keys().filter(i => i == 1) else amounts.keys()
      settlement(x, j, amounts, written, true, bug)
    }
    else if (e.kind == "ImportInvalid") spend(move(x, j, j.with("status", "failed")))
    else if (e.kind == "SettleLost") {
      if (bug == "lost_job_unsettled") x.with("jobs", retainJobs(x, j))
      else {
        val terminal = if (j.status == "scheduled") j.with("status", "failed") else j
        val lost = settlement(move(x, j, terminal), terminal, j.units.mapBy(i =>
          { actual: j.expected.get(i), outcome: "failed", exceptional: true }), j.units, false, bug)
        fenced(lost, a == x.epoch)
      }
    }
    else if (e.kind == "WorkerCrash") spend(move(x, j, j.with("crashed", true)))
    else if (e.kind == "Reap") move(x, j, { ...j, status: "scheduled", crashed: false, built: Map() })
    else if (e.kind == "BadHost" or e.kind == "ResourceRetry")
      spend(move(x, j, { ...j, status: "scheduled", built: Map() }))
    else if (e.kind == "GiveUp") move(x, j, { ...j, status: "cancelled", crashed: false })
    else if (e.kind == "Cancel") spend(move(x, j, { ...j, status: "cancelled", crashed: false }))
    else if (e.kind == "TransientFail") spend(build(x, j, a, true))
    else if (e.kind == "NewCommit") request(x.with("context", x.context + 1), bug)
    else if (e.kind == "UnihashChange") request(x.with("merged", x.merged.union(Set((x.context, a)))), bug)
    else if (e.kind == "PlannerCrash") spend(x.with("planner", p.with("crashed", true)))
    else if (e.kind == "LeaderFailover") spend(x.with("epoch", x.epoch + 1))
    else if (e.kind == "Retry") {
      val r = x.results.get(a)
      val reset = { ...r, actual: noSignature, outcome: "none", exceptional: false, lastSuccess: noSignature }
      val rounds = if (x.plan.context == 0) x.batchRounds else x.batchRounds.set(x.plan.context, 0)
      val waves = if (x.plan.context == 0) x.preciseWaves else x.preciseWaves.set(x.plan.context, 0)
      spend(request({ ...x, results: x.results.set(a, reset), batchRounds: rounds, preciseWaves: waves }, bug))
    }
    else if (e.kind == "Reopen" and bug == "reopen_done_job") {
      val reopened = { ...j, status: "scheduled", settled: false, built: Map(), applied: Set() }
      { ...(move(x.with("jobs", x.jobs.put(j.id, j)), j, reopened)), lastSettled: noJob }
    }
    else x
  }

  pure def s1(x: State): bool = x.audit.fenced
  pure def s2(x: State): bool = x.audit.monotone
  pure def s3(x: State): bool = x.audit.successProven
  pure def s4(x: State): bool = x.audit.once
  pure def s5(x: State): bool = {
    val j = x.lastSettled
    x.audit.completeImport and (
      (j.status == "done") == (j.settled and j.applied == j.units and j.status != "failed" and j.status != "cancelled"))
  }
  pure def s6(x: State): bool = {
    val jobs = x.jobs.keys()
    val batches = jobs.filter(i => x.jobs.get(i).mode == "batch")
    batches.size() == 0 and jobs.forall(i => jobs.forall(k => i == k or
      x.jobs.get(i).units.forall(p => x.jobs.get(k).units.intersect(deps(p)).size() == 0))) or
      (batches.size() == 1 and jobs.size() == 1)
  }
  pure def s7(x: State, c: Config, bug: str): bool = not(quietIn(x, c, bug)) or (
    x.plan.context == x.context and units(c).forall(p => {
      val exceptional = x.results.get(p).exceptional or deps(p).exists(d => x.results.get(d).exceptional)
      exceptional or nonconverging(x, c, bug, p) or
        (expected(x, p) == signatureOf(x, x.context, p) and classifyIn(x, p, bug) == referenceIn(x, p))
    }))
  pure def s8(x: State): bool = x.audit.edges
  pure def s9(x: State): bool = x.audit.held
}

module yocto_model {
  import yocto_core.*
  export yocto_core.*

  const C: Config
  const BUG: str
  var s: State

  action InitAt(failures: Set[int], equivalent: Set[int], broken: int): bool = all {
    failures.subseteq(units(C)), equivalent.subseteq(units(C)), 0 <= broken and broken <= C.contexts,
    s' = initial(C, failures, equivalent, broken),
  }
  action init = {
    nondet failures = units(C).powerset().oneOf()
    nondet equivalent = Set(Set(), Set(1)).oneOf()
    nondet broken = 0.to(C.contexts).oneOf()
    InitAt(failures, equivalent, broken)
  }
  action takeEvent(e: Event): bool = all { can(s, e, C, BUG), s' = advance(s, e, C, BUG) }
  action StartPlanAt = takeEvent(act("StartPlan"))
  action CommitPlanFor(task: int, a: int): bool = takeEvent(ev("CommitPlan", task, a))
  action CommitPlanAt(a: int): bool = CommitPlanFor(s.planner.id, a)
  action ReapPlanAt = takeEvent(act("ReapPlan"))
  action IngestPlanAt(epoch: int): bool = takeEvent(at("IngestPlan", epoch))
  action ReplayPlanAt(epoch: int): bool = takeEvent(at("ReplayPlan", epoch))
  action EnqueueBatchBy(epoch: int): bool = takeEvent(at("EnqueueBatch", epoch))
  action EnqueueWaveBy(epoch: int): bool = takeEvent(at("EnqueueWave", epoch))
  action EnqueueBatchAt = EnqueueBatchBy(s.epoch)
  action EnqueueWaveAt = EnqueueWaveBy(s.epoch)
  action ClaimAt(j: int): bool = takeEvent(jobEv("Claim", j))
  action BuildUnitAt(j: int, p: int): bool = takeEvent(ev("BuildUnit", j, p))
  action BeginSigningAt(j: int): bool = takeEvent(jobEv("BeginSigning", j))
  action CommitAt(j: int, a: int): bool = takeEvent(ev("Commit", j, a))
  action ImportAt(j: int, a: int): bool = takeEvent(ev("Import", j, a))
  action ImportInvalidAt(j: int, a: int): bool = takeEvent(ev("ImportInvalid", j, a))
  action SettleLostBy(j: int, epoch: int): bool = takeEvent(ev("SettleLost", j, epoch))
  action SettleLostAt(j: int): bool = SettleLostBy(j, s.epoch)
  action ReapAt(j: int): bool = takeEvent(jobEv("Reap", j))
  action BadHostAt(j: int, a: int): bool = takeEvent(ev("BadHost", j, a))
  action ResourceRetryAt(j: int, a: int): bool = takeEvent(ev("ResourceRetry", j, a))
  action GiveUpAt(j: int): bool = takeEvent(jobEv("GiveUp", j))
  action NewCommitAt = takeEvent(act("NewCommit"))
  action UnihashChangeAt(p: int): bool = takeEvent(at("UnihashChange", p))
  action WorkerCrashAt(j: int): bool = takeEvent(jobEv("WorkerCrash", j))
  action PlannerCrashAt = takeEvent(act("PlannerCrash"))
  action LeaderFailoverAt = takeEvent(act("LeaderFailover"))
  action DuplicateCommitAt(j: int, a: int): bool = takeEvent(ev("DuplicateCommit", j, a))
  action TransientFailAt(j: int, p: int): bool = takeEvent(ev("TransientFail", j, p))
  action CancelAt(j: int): bool = takeEvent(jobEv("Cancel", j))
  action RetryAt(p: int): bool = takeEvent(at("Retry", p))
  action ReopenAt(j: int): bool = takeEvent(jobEv("Reopen", j))

  action StartPlan = StartPlanAt
  action CommitPlan = CommitPlanAt(s.planner.attempt)
  action ReapPlan = ReapPlanAt
  action IngestPlan = IngestPlanAt(s.epoch)
  action EnqueueBatch = EnqueueBatchAt
  action EnqueueWave = EnqueueWaveAt
  action Claim = { nondet j = s.jobs.keys().oneOf() ClaimAt(j) }
  action BuildUnit = {
    nondet j = s.jobs.keys().oneOf()
    nondet p = s.jobs.get(j).units.oneOf()
    BuildUnitAt(j, p)
  }
  action BeginSigning = { nondet j = s.jobs.keys().oneOf() BeginSigningAt(j) }
  action Commit = { nondet j = s.jobs.keys().oneOf() CommitAt(j, s.jobs.get(j).attempt) }
  action Import = { nondet j = s.jobs.keys().oneOf() ImportAt(j, s.jobs.get(j).attempt) }
  action ImportInvalid = { nondet j = s.jobs.keys().oneOf() ImportInvalidAt(j, s.jobs.get(j).attempt) }
  action SettleLost = { nondet j = s.jobs.keys().oneOf() SettleLostAt(j) }
  action Reap = { nondet j = s.jobs.keys().oneOf() ReapAt(j) }
  action BadHost = { nondet j = s.jobs.keys().oneOf() BadHostAt(j, s.jobs.get(j).attempt) }
  action ResourceRetry = { nondet j = s.jobs.keys().oneOf() ResourceRetryAt(j, s.jobs.get(j).attempt) }
  action GiveUp = { nondet j = s.jobs.keys().oneOf() GiveUpAt(j) }
  action WorkerCrash = { nondet j = s.jobs.keys().oneOf() WorkerCrashAt(j) }
  action TransientFail = {
    nondet j = s.jobs.keys().oneOf()
    nondet p = s.jobs.get(j).units.oneOf()
    TransientFailAt(j, p)
  }
  action Cancel = { nondet j = s.jobs.keys().oneOf() CancelAt(j) }
  action Retry = { nondet p = units(C).oneOf() RetryAt(p) }
  action Idle = takeEvent(act("Idle"))
  // DuplicateCommit and accepted replay of an already-settled Import are
  // exactly Idle here. The At APIs expose them separately for replay tests.
  action step = any {
    StartPlan, CommitPlan, ReapPlan, IngestPlan, EnqueueBatch, EnqueueWave,
    Claim, BuildUnit, BeginSigning, Commit, Import, ImportInvalid, SettleLost, Reap, GiveUp,
    NewCommitAt, UnihashChangeAt(1), WorkerCrash, PlannerCrashAt, LeaderFailoverAt,
    TransientFail, Cancel, Retry, BadHost, ResourceRetry, Idle,
  }
  def classify(p: int): str =
    if (quietIn(s, C, BUG) and nonconverging(s, C, BUG, p)) "failed" else classifyIn(s, p, BUG)
  def reference(p: int): str = referenceIn(s, p)
  def signature(context: int, p: int): int = signatureOf(s, context, p)
  val quiet = quietIn(s, C, BUG)
  val obsAdoptOld = s.observed.contains("adopt")
  val obsRejectOld = s.observed.contains("reject")
  val obsUnihashCut = s.observed.contains("cut")
  val obsPreciseToBatch = s.observed.contains("switch")
  val obsDependencyRecovered = s.observed.contains("recover")
  invariant yS1 = s1(s)
  invariant yS2 = s2(s)
  invariant yS3 = s3(s)
  invariant yS4 = s4(s)
  invariant yS5 = s5(s)
  invariant yS6 = s6(s)
  invariant yS7 = s7(s, C, BUG)
  invariant yS8 = s8(s)
  invariant yS9 = s9(s)
  invariant yS10 = s.batchRounds.keys().forall(ctx => s.batchRounds.get(ctx) <= C.maxRounds)
  invariant yS11 = s.preciseWaves.keys().forall(ctx => s.preciseWaves.get(ctx) <= C.maxWaves)
  invariant safety = all { yS1, yS2, yS3, yS4, yS5, yS6, yS7, yS8, yS9, yS10, yS11 }

  temporal fairAfterStart = all {
    weakFair(CommitPlan, s), weakFair(ReapPlan, s), weakFair(IngestPlan, s),
    weakFair(EnqueueBatch, s), weakFair(EnqueueWave, s), weakFair(SettleLost, s),
    weakFair(Claim, s), weakFair(BuildUnit, s), weakFair(Commit, s), weakFair(Import, s),
    weakFair(Reap, s), weakFair(GiveUp, s),
  }
  temporal fair = weakFair(StartPlan, s) and fairAfterStart
  val workerAvailable = s.jobs.keys().forall(j => not(s.jobs.get(j).crashed))
  temporal workersEventuallyAvailable = eventually(always(workerAvailable))
  // A larger ingested context also discharges the old context's request.
  temporal planned = 1.to(C.contexts).forall(ctx =>
    always((s.context >= ctx) implies eventually(s.plan.context >= ctx)))
  temporal yL1 = fair implies planned
  // No wave can queue until every job in the previous wave settles. The
  // recurring empty barrier discharges the obligation of each admitted job.
  temporal yL2 = (fair and workersEventuallyAvailable) implies always(eventually(s.jobs.keys().size() == 0))
  // Commits and unihash changes are finite by construction, so the model
  // necessarily has a suffix with neither. A parse error has no buildable
  // packages; its broken status still counts as a completed plan in Y-L1.
  temporal yL3 = (fair and workersEventuallyAvailable) implies eventually(always(
    s.plan.context == s.context and units(C).forall(p =>
      planBroken(s) or finalPackages.contains(classify(p)))))
  temporal yL4 = (fair and workersEventuallyAvailable) implies eventually(always(
    not(canEnqueue(s, "batch", C, BUG) and actionables(s, C, BUG).size() > 0)))
  temporal liveness = all { yL1, yL2, yL3, yL4 }
}

module yocto_tlc {
  import yocto_bounds.TLC
  import yocto_model(C = TLC, BUG = "none") as M
  action init = M::init
  action step = M::step
  invariant safety = M::safety
  temporal liveness = M::liveness
  observation obsAdoptOld = M::obsAdoptOld
  observation obsRejectOld = M::obsRejectOld
  observation obsUnihashCut = M::obsUnihashCut
  observation obsPreciseToBatch = M::obsPreciseToBatch
  observation obsDependencyRecovered = M::obsDependencyRecovered
}

module yocto_batch_tlc {
  import yocto_bounds.TLC
  pure val BATCH = TLC.with("modes", Set("batch"))
  import yocto_model(C = BATCH, BUG = "none") as M
  action init = M::init
  action step = M::step
  invariant safety = M::safety
  observation obsAdoptOld = M::obsAdoptOld
  observation obsRejectOld = M::obsRejectOld
  observation obsUnihashCut = M::obsUnihashCut
  observation obsDependencyRecovered = M::obsDependencyRecovered
}

module yocto_precise_tlc {
  import yocto_bounds.TLC
  pure val PRECISE = TLC.with("modes", Set("precise"))
  import yocto_model(C = PRECISE, BUG = "none") as M
  action init = M::init
  action step = M::step
  invariant safety = M::safety
  observation obsAdoptOld = M::obsAdoptOld
  observation obsRejectOld = M::obsRejectOld
  observation obsUnihashCut = M::obsUnihashCut
  observation obsDependencyRecovered = M::obsDependencyRecovered
}

module yocto_no_plan_fair {
  import yocto_bounds.TLC
  import yocto_model(C = TLC, BUG = "none") as M
  action init = M::init
  action step = M::step
  temporal liveness = M::fairAfterStart implies M::planned
}

module yocto_sim {
  import yocto_bounds.SIM
  import yocto_model(C = SIM, BUG = "none").*
}

module yocto_export {
  import yocto_core.*
  type TransitionTable = { machine: str, states: Set[str], initial: Set[str], transitions: Set[(str, str)] }
  pure val tables: List[TransitionTable] = List(
    { machine: "build_jobs", states: STATES, initial: INITIAL, transitions: TRANSITIONS },
    { machine: "yocto_plan_tasks", states: PLAN_STATES, initial: PLAN_INITIAL, transitions: PLAN_TRANSITIONS }
  )
  var transitionTables: List[TransitionTable]
  action init = transitionTables' = tables
  action step = transitionTables' = transitionTables
}

// Each mutant follows ordinary, guard-checked events. A short deterministic
// prefix makes the distinguishing write reachable without relying on a seed
// to select the right mode, fixture, interleaving, and fault.
module yocto_schedules {
  import yocto_core.*
  pure def planFor(task: int): List[Event] = List(act("StartPlan"), ev("CommitPlan", task, 1), at("IngestPlan", 1))
  pure val plan = planFor(1)
  pure val batch = at("EnqueueBatch", 1)
  pure val wave = at("EnqueueWave", 1)
  pure val source = act("NewCommit")
  pure val buildRoot = List(jobEv("Claim", 1), ev("BuildUnit", 1, 1))
  pure val buildBatch = buildRoot.concat(List(ev("BuildUnit", 1, 2)))
  pure val commitFirst = ev("Commit", 1, 1)
  pure val importFirst = ev("Import", 1, 1)
  pure val rootJob = plan.concat(List(wave)).concat(buildRoot)
  pure val batchJob = plan.concat(List(batch)).concat(buildBatch)
  pure val finishedBatch = batchJob.concat(List(commitFirst))
  pure val doneBatch = finishedBatch.concat(List(importFirst))

  pure val staleCommit = plan.concat(List(wave, jobEv("Claim", 1), jobEv("WorkerCrash", 1),
    jobEv("Reap", 1))).concat(buildRoot).concat(List(commitFirst))
  pure val stalePlan = List(act("StartPlan"), act("PlannerCrash"), act("ReapPlan"),
    act("StartPlan"), ev("CommitPlan", 1, 1))
  pure val staleTask = plan.concat(List(source, act("StartPlan"), ev("CommitPlan", 1, 1)))
  pure val staleEpoch = List(act("StartPlan"), ev("CommitPlan", 1, 1), act("LeaderFailover"), at("IngestPlan", 1))
  pure val outOfOrder = plan.concat(List(source)).concat(planFor(2)).concat(List(at("ReplayPlan", 1)))
  pure val oldPlan = rootJob.concat(List(source)).concat(planFor(2)).concat(List(commitFirst, importFirst))
  pure val mismatch = List(source).concat(plan).concat(List(batch)).concat(buildRoot).concat(List(
    at("UnihashChange", 1), ev("BuildUnit", 1, 2), commitFirst, importFirst))
  pure val confirmMismatch = doneBatch.concat(List(source)).concat(planFor(2))
  pure val reimport = doneBatch.concat(List(importFirst))
  pure val split = doneBatch
  pure val foreign = rootJob.concat(List(commitFirst, importFirst))
  pure val runnableOnly = finishedBatch.concat(List(source)).concat(planFor(2)).concat(List(batch))
  pure val mixed = plan.concat(List(wave, source)).concat(planFor(2)).concat(List(batch))
  pure val coalesce = List(act("StartPlan"), source, ev("CommitPlan", 1, 1), at("IngestPlan", 1))
  pure val sticky = doneBatch.concat(List(source)).concat(planFor(2)).concat(List(batch, jobEv("Claim", 2),
    ev("BuildUnit", 2, 1), ev("Commit", 2, 1), ev("Import", 2, 1))).concat(planFor(3))
  pure val lost = plan.concat(List(batch, jobEv("Cancel", 1), ev("SettleLost", 1, 1)))
  pure val reopen = doneBatch.concat(List(jobEv("Reopen", 1)))
  pure val notHeld = doneBatch.concat(planFor(2)).concat(List(batch))
}

module yocto_mutation {
  import yocto_bounds.TLC
  import yocto_core.*
  const BUG: str
  const PATH: List[Event]
  const TARGET: int
  const FAILURES: Set[int]
  const BROKEN: int
  var s: State
  var index: int
  action init = all { s' = initial(TLC, FAILURES, Set(1), BROKEN), index' = 0 }
  action step = all {
    index < PATH.length(),
    can(s, PATH.nth(index), TLC, BUG),
    s' = advance(s, PATH.nth(index), TLC, BUG),
    index' = index + 1,
  }
  invariant safety =
    if (TARGET == 1) s1(s)
    else if (TARGET == 2) s2(s)
    else if (TARGET == 3) s3(s)
    else if (TARGET == 4) s4(s)
    else if (TARGET == 5) s5(s)
    else if (TARGET == 6) s6(s)
    else if (TARGET == 7) s7(s, TLC, BUG)
    else if (TARGET == 8) s8(s)
    else s9(s)
}

module yocto_bug_commit_stale_attempt {
  import yocto_schedules.staleCommit
  import yocto_mutation(BUG = "commit_stale_attempt", PATH = staleCommit, TARGET = 1, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_plan_stale_attempt {
  import yocto_schedules.stalePlan
  import yocto_mutation(BUG = "plan_stale_attempt", PATH = stalePlan, TARGET = 1, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_plan_stale_task {
  import yocto_schedules.staleTask
  import yocto_mutation(BUG = "plan_stale_task", PATH = staleTask, TARGET = 1, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_ingest_stale_epoch {
  import yocto_schedules.staleEpoch
  import yocto_mutation(BUG = "ingest_stale_epoch", PATH = staleEpoch, TARGET = 1, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_ingest_out_of_order {
  import yocto_schedules.outOfOrder
  import yocto_mutation(BUG = "ingest_out_of_order", PATH = outOfOrder, TARGET = 2, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_adopt_old_plan {
  import yocto_schedules.oldPlan
  import yocto_mutation(BUG = "adopt_old_plan", PATH = oldPlan, TARGET = 2, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_success_on_mismatch {
  import yocto_schedules.mismatch
  import yocto_mutation(BUG = "success_on_mismatch", PATH = mismatch, TARGET = 3, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_confirm_mismatched_signature {
  import yocto_schedules.confirmMismatch
  import yocto_mutation(BUG = "confirm_mismatched_signature", PATH = confirmMismatch, TARGET = 3,
    FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_reimport_appends {
  import yocto_schedules.reimport
  import yocto_mutation(BUG = "reimport_appends", PATH = reimport, TARGET = 4, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_split_import {
  import yocto_schedules.split
  import yocto_mutation(BUG = "split_import", PATH = split, TARGET = 5, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_omit_result_row {
  import yocto_schedules.doneBatch
  import yocto_mutation(BUG = "omit_result_row", PATH = doneBatch, TARGET = 5, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_foreign_unit {
  import yocto_schedules.foreign
  import yocto_mutation(BUG = "foreign_unit", PATH = foreign, TARGET = 5, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_runnable_key_only {
  import yocto_schedules.runnableOnly
  import yocto_mutation(BUG = "runnable_key_only", PATH = runnableOnly, TARGET = 6, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_mixed_modes {
  import yocto_schedules.mixed
  import yocto_mutation(BUG = "mixed_modes", PATH = mixed, TARGET = 6, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_coalesce_into_running {
  import yocto_schedules.coalesce
  import yocto_mutation(BUG = "coalesce_into_running", PATH = coalesce, TARGET = 7, FAILURES = Set(), BROKEN = 1).*
}
module yocto_bug_blocked_is_sticky {
  import yocto_schedules.sticky
  import yocto_mutation(BUG = "blocked_is_sticky", PATH = sticky, TARGET = 7, FAILURES = Set(1), BROKEN = 0).*
}
module yocto_bug_lost_job_unsettled {
  import yocto_schedules.lost
  import yocto_mutation(BUG = "lost_job_unsettled", PATH = lost, TARGET = 7, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_reopen_done_job {
  import yocto_schedules.reopen
  import yocto_mutation(BUG = "reopen_done_job", PATH = reopen, TARGET = 8, FAILURES = Set(), BROKEN = 0).*
}
module yocto_bug_failure_not_held {
  import yocto_schedules.notHeld
  import yocto_mutation(BUG = "failure_not_held", PATH = notHeld, TARGET = 9, FAILURES = Set(1), BROKEN = 0).*
}
