// Finite model of the bounded SCC ledger and its scheduler decision. Two
// concrete members, two waves, one external invalidation, one leader failover
// and a split/merge pair. Solver output abstracts actual-input comparison:
// completion may satisfy the member and dirty one member of the component.
module scc {
  pure val members = Set(1, 2)
  pure val limit = 2
  type Slot = (int, int, int) // generation, concrete member, wave
  type State = {
    generation: int, epoch: int, split: bool, graphChanges: int,
    wave: int -> int, phase: int -> str, wanted: Set[int], gates: Set[int],
    slots: Set[Slot], succeeded: Set[Slot], failed: Set[Slot], stable: int -> int,
  }
  var s: State

  pure def initial(gates: Set[int]): State = {
    generation: 1, epoch: 1, split: false, graphChanges: 0,
    wave: members.mapBy(_ => 1), phase: members.mapBy(_ => "running"),
    wanted: members, gates: gates, slots: Set(), succeeded: Set(),
    failed: Set(), stable: members.mapBy(_ => 0),
  }
  pure def component(x: State, p: int): Set[int] = if (x.split) Set(p) else members
  pure def current(x: State, p: int): Slot = (x.generation, p, x.wave.get(p))
  pure def activeJobs(x: State, ps: Set[int]): Set[Slot] =
    x.slots.filter(j => j._1 == x.generation and ps.contains(j._2))
  pure def pending(x: State, ps: Set[int]): Set[Slot] =
    activeJobs(x, ps).exclude(x.succeeded.union(x.failed))
  pure def dirty(x: State, ps: Set[int]): Set[int] = x.wanted.intersect(ps)
  pure def runnable(x: State, ps: Set[int]): Set[int] = dirty(x, ps).exclude(x.gates)
  pure def dispatchable(x: State, ps: Set[int]): Set[int] =
    runnable(x, ps).filter(p => not(x.slots.contains(current(x, p))))
  pure def feedback(x: State, ps: Set[int]): bool =
    runnable(x, ps).exists(p => x.succeeded.contains(current(x, p)))
  pure def decision(x: State, p: int): str = {
    val ps = component(x, p)
    if (x.phase.get(p) != "running") "wait"
    else if (activeJobs(x, ps).intersect(x.failed).size() > 0) "failed"
    else if (dispatchable(x, ps).size() > 0) "dispatch"
    else if (pending(x, ps).size() > 0) "wait"
    else if (feedback(x, ps)) if (x.wave.get(p) < limit) "advance" else "limit"
    else if (dirty(x, ps).size() > 0 or x.gates.intersect(ps).size() > 0) "wait"
    else "promote"
  }

  pure def plan(x: State, p: int, generation: int, epoch: int): State = {
    val ps = component(x, p)
    val d = decision(x, p)
    if (generation != x.generation or epoch != x.epoch) x
    else if (d == "dispatch") { ...x, slots: x.slots.union(dispatchable(x, ps).map(q => current(x, q))) }
    else if (d == "advance") { ...x, wave: ps.fold(x.wave, (ws, q) => ws.set(q, ws.get(q) + 1)) }
    else if (d == "limit") { ...x, phase: ps.fold(x.phase, (ph, q) => ph.set(q, "limited")) }
    else if (d == "failed") { ...x, phase: ps.fold(x.phase, (ph, q) => ph.set(q, "failed")) }
    else if (d == "promote") {
      ...x, phase: ps.fold(x.phase, (ph, q) => ph.set(q, "promoted")),
      stable: ps.fold(x.stable, (st, q) => st.set(q, x.generation)),
    } else x
  }

  // The token survives failover and topology changes. Old generations,
  // duplicate outcomes and canceled jobs have no write authority.
  pure def complete(x: State, j: Slot, result: str, changed: int): State = {
    val p = j._2
    if (j._1 != x.generation or x.phase.get(p) != "running"
        or not(pending(x, Set(p)).contains(j))) x
    else if (result == "failed") { ...x, failed: x.failed.union(Set(j)) }
    else {
      val clean = x.wanted.exclude(Set(p))
      val wanted = if (component(x, p).contains(changed)) clean.union(Set(changed)) else clean
      { ...x, succeeded: x.succeeded.union(Set(j)), wanted: wanted }
    }
  }

  action InitAt(gates: Set[int]): bool = s' = initial(gates)
  action init = {
    nondet gates = members.powerset().oneOf()
    InitAt(gates)
  }
  action PlanAt(p: int, generation: int, epoch: int): bool = s' = plan(s, p, generation, epoch)
  action CompleteAt(j: Slot, result: str, changed: int): bool = s' = complete(s, j, result, changed)
  action Plan = {
    nondet p = members.oneOf()
    all { decision(s, p) != "wait", PlanAt(p, s.generation, s.epoch) }
  }
  action Complete = {
    nondet j = pending(s, members).oneOf()
    nondet result = Set("succeeded", "failed").oneOf()
    nondet changed = Set(0, 1, 2).oneOf()
    all { s.phase.get(j._2) == "running", CompleteAt(j, result, changed) }
  }
  action Replay = {
    nondet j = s.slots.oneOf()
    all {
      not(pending(s, members).contains(j)) or s.phase.get(j._2) != "running",
      CompleteAt(j, "succeeded", j._2),
    }
  }
  action Failover = all { s.epoch == 1, s' = s.with("epoch", 2) }
  action StalePlan = {
    nondet p = members.oneOf()
    any {
      all { s.epoch == 2, PlanAt(p, s.generation, 1) },
      all { s.generation == 2, PlanAt(p, 1, s.epoch) },
    }
  }
  action Reconcile = all {
    s.graphChanges < 2,
    members.forall(p => s.phase.get(p) == "running"),
    s' = {
      ...s, split: not(s.split), graphChanges: s.graphChanges + 1,
      wave: if (s.split) {
        val top = members.fold(1, (n, p) => if (s.wave.get(p) > n) s.wave.get(p) else n)
        members.mapBy(_ => top)
      } else s.wave,
    },
  }
  action ResolveAt(p: int): bool = all {
    s.gates.contains(p),
    s' = s.with("gates", s.gates.exclude(Set(p))),
  }
  action Resolve = {
    nondet p = s.gates.oneOf()
    ResolveAt(p)
  }
  action ExternalChange = all {
    s.generation == 1,
    s' = {
      ...s, generation: 2, wave: members.mapBy(_ => 1), phase: members.mapBy(_ => "running"),
      wanted: members,
    },
  }
  action step = any {
    Plan, Complete, Replay, Failover, StalePlan, Reconcile, Resolve, ExternalChange, s' = s,
  }

  invariant budget = all {
    members.forall(p => 1 <= s.wave.get(p) and s.wave.get(p) <= limit),
    Set(1, 2).forall(g => s.slots.filter(j => j._1 == g).size() <= members.size() * limit),
    s.slots.forall(j => j._1 <= s.generation and members.contains(j._2) and 1 <= j._3 and j._3 <= limit),
    activeJobs(s, members).forall(j => j._3 <= s.wave.get(j._2)),
    s.split or (s.wave.get(1) == s.wave.get(2) and s.phase.get(1) == s.phase.get(2)),
  }
  invariant settledOnce = all {
    s.succeeded.subseteq(s.slots),
    s.failed.subseteq(s.slots),
    s.succeeded.intersect(s.failed).size() == 0,
  }
  invariant visibility = members.forall(p => {
    val stable = s.stable.get(p)
    val ps = component(s, p)
    all {
      stable <= s.generation,
      (stable == s.generation) == (s.phase.get(p) == "promoted"),
      stable == s.generation implies all {
        pending(s, ps).size() == 0, activeJobs(s, ps).intersect(s.failed).size() == 0,
        dirty(s, ps).size() == 0, s.gates.intersect(ps).size() == 0,
      },
      s.phase.get(p) == "limited" implies all {
        s.wave.get(p) == limit, pending(s, ps).size() == 0, feedback(s, ps),
        stable < s.generation,
      },
    }
  })
  invariant noEmptyFeedback = members.forall(p => {
    val ps = component(s, p)
    Set("advance", "limit").contains(decision(s, p)) implies all {
      runnable(s, ps).exists(q => s.succeeded.contains(current(s, q))),
      pending(s, ps).size() == 0, dispatchable(s, ps).size() == 0,
    }
  })
  invariant fenced = all {
    members.forall(p => all {
      plan(s, p, s.generation, s.epoch - 1) == s,
      plan(s, p, s.generation - 1, s.epoch) == s,
    }),
    s.slots.forall(j =>
      (j._1 < s.generation or s.succeeded.contains(j) or s.failed.contains(j))
        implies complete(s, j, "succeeded", j._2) == s),
  }
  invariant safety = all { budget, settledOnce, visibility, noEmptyFeedback, fenced }

  // Failover, graph reconciliation and genuine external changes are bounded
  // distractions, not fair. If external gates eventually stay clear, fair
  // scheduling and settlement must promote, limit, or fail every component.
  temporal fair = weakFair(Plan, s) and weakFair(Complete, s)
  temporal liveness = (fair and eventually(always(s.gates.size() == 0))) implies
    eventually(always(members.forall(p => s.phase.get(p) != "running")))

  run splitFailoverReplayMergeTest = InitAt(Set())
    .then(Reconcile).then(PlanAt(1, 1, 1)).then(Failover)
    .then(CompleteAt((1, 1, 1), "succeeded", 1))
    .then(CompleteAt((1, 1, 1), "failed", 0))
    .expect(s.failed.size() == 0 and s.succeeded == Set((1, 1, 1)) and s.wanted == members)
    .then(PlanAt(1, 1, 2))
    .expect(s.wave.get(1) == 2 and s.wave.get(2) == 1)
    .then(Reconcile)
    .expect(s.generation == 1 and s.wave.get(2) == 2 and s.slots == Set((1, 1, 1)))
    .then(PlanAt(1, 1, 1))
    .expect(s.slots == Set((1, 1, 1)) and safety)
    .then(PlanAt(1, 1, 2))
    .expect(s.slots == Set((1, 1, 1), (1, 1, 2), (1, 2, 2)) and safety)

  run externalWaitAndSupersessionTest = InitAt(Set(2))
    .then(PlanAt(1, 1, 1))
    .then(CompleteAt((1, 1, 1), "succeeded", 0))
    .then(PlanAt(1, 1, 1))
    .expect(s.wave.get(1) == 1 and s.phase.get(1) == "running" and s.stable.get(1) == 0)
    .then(ResolveAt(2)).then(PlanAt(1, 1, 1))
    .then(ExternalChange).then(PlanAt(1, 1, 1)).then(CompleteAt((1, 2, 1), "succeeded", 0))
    .expect(s.succeeded == Set((1, 1, 1)) and s.stable.get(1) == 0 and s.generation == 2 and safety)

  run feedbackUsesLastWaveTest = InitAt(Set())
    .then(PlanAt(1, 1, 1))
    .then(CompleteAt((1, 1, 1), "succeeded", 0))
    .then(CompleteAt((1, 2, 1), "succeeded", 1))
    .then(PlanAt(1, 1, 1)).then(PlanAt(1, 1, 1))
    .expect(s.wave.get(1) == 2 and s.slots == Set((1, 1, 1), (1, 2, 1), (1, 1, 2)))
    .then(CompleteAt((1, 1, 2), "succeeded", 1)).then(PlanAt(1, 1, 1))
    .expect(s.phase.get(1) == "limited" and s.stable.get(1) == 0 and safety)
}
