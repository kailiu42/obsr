// Induction on the live footprint. Check the actual write *before* forgetting
// history: in particular, a bad seal, GC, edge or CAS must not be projected
// away. See README for the frame argument for directories outside the footprint.
module publish_induction {
  import publish_core.* from "./publish"
  import publish_bounds.TLC from "./publish"
  import publish_progress_relation.* from "./progress"

  pure def bit(b: bool): int = if (b) 1 else 0
  pure def owes(p: PubState): bool = not(withdrawn(p)) and
    (visible(p) < requested(p) or not(covered(p)))
  pure def disruptionsLeft(f: Faults): int = TLC.budget - faultsSpent(f)

  pure def actorRank(a: Publisher, pending: bool, dirty: bool): int =
    if (a.phase == "down") 13
    else if (a.phase == "needsRecover") 12
    else if (a.phase == "begun") 11
    else if (a.phase == "staged") 10
    else if (a.phase == "meta") 9
    else if (a.phase == "signed") 8
    else if (a.phase == "sealed") 7
    else if (a.phase == "switched") 5
    else if (a.phase == "flipped") 4
    else if (a.phase == "idle") (if (pending or dirty) 3 else 0)
    else if (a.phase == "acquired") 2
    // A dirty, nonpending ready actor can Ack without clearing dirt. RecoverPub
    // from acquired cannot produce such a ready actor: it repairs and exits.
    else if (a.phase == "ready") (if (dirty and not(pending)) 4 else 1)
    else 0

  // Mixed-radix encoding of (remaining faults and external changes, remaining PG writes,
  // dirty, pending, actor sum). A PG write or an external change may reset
  // lower digits; otherwise repair, Ack, and actor phase progress descend.
  pure def rank(p: PubState, f: Faults): int = {
    // Reserve another set of withdrawals for the epoch after Unpublish.
    // Spending Unpublish can restore the current set but consumes this reserve.
    val withdrawalsLeft = ids.size() * (1 + bit(allowed(f, "Unpublish", TLC))) - p.withdrawals.size()
    val external = disruptionsLeft(f) + ids.size() - requested(p) + withdrawalsLeft + 1 - p.policy
    val writes = MAX_GEN - 1 - p.generation
    val dirty = not(converged(p))
    val actorsLeft = ids.fold(0, (n, i) => n + actorRank(p.actors.get(i), p.pending, dirty))
    (((external * MAX_GEN + writes) * 2 + bit(dirty)) * 2 + bit(p.pending))
      * actorRankRadix + actorsLeft
  }

  // The abstract fuel bounds the rank, rather than equaling it after each
  // step. Descending by one on the abstract side is enough even when a
  // concrete step drops several rank units.
  pure def rankState(p: PubState, f: Faults): Progress =
    { fuel: rank(p, f), dirty: not(converged(p)), owed: owes(p) }
  pure def rankDomain(p: PubState, f: Faults): bool = all {
    f.count >= 0 and disruptionsLeft(f) >= 0,
    p.inputs.subseteq(ids), p.withdrawals.subseteq(p.pgInputs), p.pgApplied.subseteq(p.withdrawals),
    0 <= p.pgPolicy and p.pgPolicy <= p.policy and p.policy <= 1,
    p.generation >= 0 and p.generation < MAX_GEN,
  }
  pure val initialRefines: bool = all {
    rankDomain(pubInit, clean),
    rankState(pubInit, clean) == startProgress,
    validProgress(startProgress),
  }

  // Pick enabled concrete weak-fair actions; no witness spends a fault.
  // SignMeta is a candidate only for demand, whose transfer assumes the
  // signer is permanently available on a suffix.
  pure def witnessKind(p: PubState, i: int): str = {
    val phase = p.actors.get(i).phase
    if (phase == "idle") "Acquire"
    else if (phase == "down") "RestartPub"
    else if (phase == "needsRecover" or phase == "acquired") "RecoverPub"
    else if (phase == "ready") (if (needsBuild(p)) "Begin" else "Ack")
    else if (phase == "begun") "Stage"
    else if (phase == "staged") "Meta"
    else if (phase == "meta") "SignMeta"
    else if (phase == "signed") "Seal"
    else if (phase == "sealed") "Switch"
    else if (phase == "switched") "Flip"
    else if (phase == "flipped") "Ack"
    else "Idle"
  }
  pure def witnessEvents(p: PubState): Set[Event] =
    ids.map(i => at(witnessKind(p, i), i)).filter(e =>
      e.kind != "Idle" and not(crashes.contains(e.kind) or disruptions.contains(e.kind))
        and canPub(p, e, TLC))

  pure def witnesses(p: PubState): bool =
    if (converged(p) and not(owes(p))) true
    else {
      val ws = witnessEvents(p)
      all {
        converged(p) or ws.exists(e => Set("RestartPub", "RecoverPub", "Flip").contains(e.kind)),
        not(owes(p)) or ws.size() > 0,
      }
    }

  pure def refines(p: PubState, f: Faults, e: Event, q: PubState, h: Faults): bool = {
    val a = rankState(p, f)
    val b = rankState(q, h)
    all {
      rankDomain(p, f), rankDomain(q, h), validProgress(a), validProgress(b),
      if (Set("Tick", "GC", "Idle").contains(e.kind)) all {
        b == a,
        // On a stuttering suffix the same event stays enabled, not merely
        // some possibly changing member of the weak-fair action families.
        not(a.dirty or a.owed) or witnessEvents(p) == witnessEvents(q),
      } else all {
        b.fuel < a.fuel,
        advances(a, b.with("fuel", a.fuel - 1)),
      },
    }
  }

  var p: PubState
  var f: Faults
  var checked: bool

  pure def activeDirs(s: PubState): Set[int] =
    ids.filter(i => building(s.actors.get(i))).map(i => s.actors.get(i).generation)
  pure def footprint(s: PubState): Set[int] =
    activeDirs(s).union(Set(s.pg, s.current)).exclude(Set(0))

  // Begin allocates above every existing name. An orphan cannot alias a
  // later Stage. A switched actor must re-read PG, never use its old target.
  pure def shape(s: PubState): bool = all {
    s.snapshots.keys().forall(g => g > 0 and g <= s.generation),
    s.pg == 0 or s.pg < s.generation,
    s.current == 0 or s.current < s.generation,
    ids.forall(i => {
      val a = s.actors.get(i)
      val g = a.generation
      if (building(a)) all {
        g > 0, g <= s.generation,
        a.phase != "begun" or not(s.snapshots.keys().contains(g)),
        if (s.snapshots.keys().contains(g)) s.snapshots.get(g).owner == i
        else a.phase == "begun" or g < s.generation,
      } else true
    }),
  }
  pure def footprintView(s: PubState): PubState = {
    val live = s.snapshots.keys().intersect(footprint(s))
    val actorsKept = ids.mapBy(i => {
      val a = s.actors.get(i)
      if (building(a)) a else idlePublisher.with("phase", a.phase)
    })
    val directories = live.mapBy(g => {
      val dir = s.snapshots.get(g)
      // A superseded builder can still seal or lose this directory, but
      // cannot stage a projection or commit it under the current CAS.
      if (g < s.generation and g != s.pg and g != s.current)
        { ...dir, inputs: Set(), withdrawals: Set(), policy: 0, projected: false }
      else dir
    })
    { ...s, actors: actorsKept, snapshots: directories,
      ghost: s.ghost.with("edges", Set()) }
  }

  // Preserve all equalities and relative order among live names. Keep the
  // actual PG row generation (including its remaining write budget).
  pure def olderNames(s: PubState): Set[int] =
    footprint(s).union(Set(s.ghost.currentFloor)).filter(g => g > 0 and g < s.generation)
  pure def compactName(older: Set[int], g: int): int =
    if (older.contains(g)) older.filter(h => h <= g).size() else g

  pure def otherReplica(i: int): int = if (i == 0) 0 else 3 - i

  // Orient the live footprint using only fields preserved by name compaction.
  // The phase ranks at (pending=true, dirty=false) distinguish publisher
  // phases. If those and both actor records tie, only directory owners can
  // distinguish the two orientations.
  pure def swapNeeded(live: PubState): bool =
    if (live.lock != 0) live.lock == 2
    else if (live.beginOwner != 0) live.beginOwner == 2
    else {
      val a = live.actors.get(1)
      val b = live.actors.get(2)
      val ra = actorRank(a, true, false)
      val rb = actorRank(b, true, false)
      if (ra != rb) ra < rb
      else if (a.generation != b.generation) a.generation < b.generation
      else if (a.target != b.target) a.target < b.target
      else {
        val newest = live.snapshots.keys().fold(0, (last, g) => if (g > last) g else last)
        if (newest == 0) false else live.snapshots.get(newest).owner == 2
      }
    }

  pure def representative(s: PubState): PubState = {
    val live = footprintView(s)
    val older = olderNames(live)
    val swap = swapNeeded(live)
    def name(g) = compactName(older, g)
    def replica(i) = if (swap) otherReplica(i) else i
    val directories = live.snapshots.keys()
      .map(g => {
        val dir = live.snapshots.get(g)
        (name(g), if (swap) dir.with("owner", otherReplica(dir.owner)) else dir)
      }).setToMap()
    {
      ...live,
      actors: ids.mapBy(i => {
        val a = live.actors.get(replica(i))
        { ...a, generation: name(a.generation), target: name(a.target) }
      }),
      lock: replica(live.lock), beginOwner: replica(live.beginOwner),
      snapshots: directories, pg: name(live.pg), current: name(live.current),
      ghost: live.ghost.with("currentFloor", name(live.ghost.currentFloor)),
    }
  }

  // Global controls use a dummy i; j is either a directory name, an input
  // ID, or a dummy argument, never a publisher ID.
  pure def swapEvent(e: Event): Event =
    if (publisherActions.exclude(Set("Redeliver")).contains(e.kind) or e.kind == "GC")
      e.with("i", otherReplica(e.i))
    else e

  // Include either import order and every phase of both publishers, even
  // the replica whose advisory session was disconnected.
  pure val controls = actors(publisherActions.exclude(Set("Redeliver")))
    .union(withdrawalEvents)
    .union(Set(at("Tick", 1), at("Redeliver", 1), policyChange, env(1), env(2)))
  pure def events(s: PubState): Set[Event] =
    controls.union(ids.map(i => s.snapshots.keys().map(g => event("GC", i, g))).flatten())

  // An omitted directory is not referenced or writable. Its only possible
  // non-stuttering local operation is removal. Exercise the actual guard
  // and deletion for both grace values and all three generation comparisons.
  pure def frameCase(g: int, grace: int): bool = {
    val dir = { owner: 1, inputs: Set(1), withdrawals: Set(), policy: 0,
      sealed: true, projected: true, committed: false, grace: grace }
    val s = { ...pubInit, generation: 2, inputs: Set(1), pending: true, snapshots: Map(g -> dir) }
    val gc = event("GC", 1, g)
    val t = age(s)
    all {
      representative(t) == representative(s),
      t.snapshots.get(g).grace == 0,
      canPub(s, gc, TLC) == (g < s.generation and grace == 0),
      if (canPub(s, gc, TLC)) {
        val q = pubNext(s, gc, TLC)
        ps5(q) and representative(q) == representative(s) and refines(s, clean, gc, q, clean)
      } else true,
    }
  }

  // Compare real writes from a current or superseded build with the same
  // writes from its representative, translating GC's directory argument.
  pure def retainedFrameCase(phase: str, stale: bool, grace: int): bool = {
    val g = if (stale) 6 else 8
    val served = { owner: 2, inputs: Set(1), withdrawals: Set(), policy: 0,
      sealed: true, projected: true, committed: true, grace: grace }
    val dir = { owner: 1, inputs: ids, withdrawals: Set(2), policy: 1,
      sealed: phase == "sealed", projected: stale and phase == "sealed",
      committed: false, grace: grace }
    val pointers = Map(2 -> served, 4 -> served)
    val s = {
      ...pubInit, actors: Map(1 -> { ...idlePublisher, phase: phase, generation: g },
        2 -> idlePublisher.with("phase", "needsRecover")),
      lock: 1, status: "publishing", generation: 8, beginOwner: 1,
      pg: 4, pgInputs: served.inputs, current: 2, inputs: ids, withdrawals: Set(),
      policy: 1, pending: true, ghost: pubInit.ghost.with("currentFloor", 2),
      snapshots: if (phase == "begun") pointers
                 else pointers.put(g, if (stale) dir else dir.with("withdrawals", Set())),
    }
    val t = representative(s)
    val swap = swapNeeded(footprintView(s))
    all {
      safePub(s), shape(s), safePub(t), shape(t),
      rankState(s, clean) == rankState(t, clean), representative(t) == t,
      events(s).forall(e => {
        val byName = if (e.kind == "GC") e.with("j", compactName(olderNames(s), e.j))
                     else e
        val translated = if (swap) swapEvent(byName) else byName
        val allowedHere = canPub(s, e, TLC)
        allowedHere == canPub(t, translated, TLC) and
          (if (allowedHere and allowed(clean, e.kind, TLC)) {
            val q = pubNext(s, e, TLC)
            val r = pubNext(t, translated, TLC)
            val h = spend(clean, e.kind)
            all {
              safePub(q) == safePub(r), shape(q) == shape(r),
              refines(s, clean, e, q, h) == refines(t, clean, translated, r, h),
              representative(q) == representative(r),
            }
          } else true)
      }),
    }
  }

  action init = all {
    p' = pubInit, f' = clean,
    checked' = (initialRefines and representative(pubInit) == pubInit and
      1.to(3).forall(g => 0.to(GRACE_TICKS).forall(t => frameCase(g, t))) and
      Set("begun", "staged", "meta", "signed", "sealed").forall(phase =>
        Set(false, true).forall(stale =>
          0.to(GRACE_TICKS).forall(t => retainedFrameCase(phase, stale, t))))),
  }

  action step = {
    nondet e = events(p).oneOf()
    all {
      allowed(f, e.kind, TLC), canPub(p, e, TLC),
      {
        val q = pubNext(p, e, TLC)
        val h = spend(f, e.kind)
        all {
          checked' = (safePub(q) and shape(q) and refines(p, f, e, q, h)),
          p' = representative(q), f' = h,
        }
      },
    }
  }
  invariant safety = checked and safePub(p) and shape(p) and witnesses(p)
  pure def isFenced(s: PubState, faults: Faults): bool =
    faults.seen.contains("LockLoss") and faults.count == 2 and s.pg != 0
  pure def isInterruptedFlip(s: PubState): bool =
    s.pg != s.current and ids.exists(i => s.actors.get(i).phase == "down")
  observation fenced = isFenced(p, f)
  observation interruptedFlip = isInterruptedFlip(p)
}
