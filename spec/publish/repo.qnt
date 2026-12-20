module publishing {
  import publish_schema.* from "./schema"
  import protocol_types.* from "./types"
  import time.* from "../common/time"

  // Two imports, four withdrawals and one policy revision may each need a
  // round. The remaining writes cover faulted Begins, Fail and Unpublish.
  pure val MAX_GEN = 24
  pure val GRACE_TICKS = 1

  // Zero denotes a null pointer or the absence of an advisory lock owner.
  type Publisher = {
    phase: str, generation: int, target: int
  }
  type Snapshot = {
    owner: int, inputs: Set[int], withdrawals: Set[int], policy: int,
    sealed: bool, projected: bool, committed: bool, grace: int
  }
  type PubGhost = {
    sealedOk: bool, sourceOk: bool, fenceOk: bool, gcOk: bool,
    currentFloor: int, monotone: bool, edgesOk: bool, edges: Set[(str, str)]
  }
  type PubState = {
    actors: int -> Publisher, lock: int,
    status: str, generation: int, beginOwner: int, pg: int,
    pgInputs: Set[int], pgApplied: Set[int], pgPolicy: int,
    snapshots: int -> Snapshot, current: int,
    inputs: Set[int], withdrawals: Set[int], policy: int, pending: bool, unpublished: bool,
    ghost: PubGhost
  }

  pure val idlePublisher: Publisher = {
    phase: "idle", generation: 0, target: 0
  }
  pure val pubInit: PubState = {
    actors: ids.mapBy(_ => idlePublisher), lock: 0,
    status: "absent", generation: 0, beginOwner: 0, pg: 0,
    pgInputs: Set(), pgApplied: Set(), pgPolicy: 0,
    snapshots: Map(), current: 0,
    inputs: Set(), withdrawals: Set(), policy: 0, pending: false, unpublished: false,
    ghost: {
      sealedOk: true, sourceOk: true, fenceOk: true, gcOk: true,
      currentFloor: 0, monotone: true, edgesOk: true, edges: Set()
    }
  }

  pure def requested(p: PubState): int = p.inputs.size()
  pure def withdrawn(p: PubState): bool = p.unpublished
  pure def converged(p: PubState): bool = p.current == p.pg
  pure def snapshotPackages(s: Snapshot): Set[int] = s.inputs.exclude(s.withdrawals)
  // Input 2 represents the package with a required detached companion.
  pure def snapshotCompanions(s: Snapshot): Set[int] = snapshotPackages(s).intersect(Set(2))
  pure def linked(p: PubState, g: int): bool =
    if (p.snapshots.keys().contains(g)) p.snapshots.get(g).sealed else false
  pure def committed(p: PubState, g: int): bool =
    if (linked(p, g)) {
      val s = p.snapshots.get(g)
      s.committed and s.projected
    } else false
  pure def visible(p: PubState): int =
    if (linked(p, p.current)) p.snapshots.get(p.current).inputs.size() else 0
  pure def metaNeedsSigner(p: PubState, i: int): bool =
    p.snapshots.keys().contains(p.actors.get(i).generation)

  pure def withdrawalsCovered(p: PubState): bool = p.withdrawals.subseteq(p.pgApplied)
  pure def covered(p: PubState): bool =
    p.inputs.subseteq(p.pgInputs) and p.policy == p.pgPolicy and withdrawalsCovered(p)
  pure def needsBuild(p: PubState): bool = p.pending and not(covered(p))
  pure def cas(p: PubState, a: Publisher): bool =
    p.status == "publishing" and p.generation == a.generation
  pure def freshInputs(p: PubState, s: Snapshot): bool =
    s.inputs == p.inputs and s.withdrawals == p.withdrawals
  pure def freshPolicy(p: PubState, s: Snapshot): bool = s.policy == p.policy
  pure def canStageProjection(p: PubState, a: Publisher, c: Config): bool =
    (cas(p, a) or c.bugs.contains("switch_no_cas")) and linked(p, a.generation)
  pure def canSwitch(p: PubState, a: Publisher, c: Config): bool =
    if (canStageProjection(p, a, c)) {
      val dir = p.snapshots.get(a.generation)
      freshInputs(p, dir) and (freshPolicy(p, dir) or c.bugs.contains("switch_old_policy"))
    } else false
  pure def building(a: Publisher): bool =
    Set("begun", "staged", "meta", "signed", "sealed", "preflipped").contains(a.phase)

  pure def setActor(p: PubState, i: int, a: Publisher): PubState =
    p.with("actors", p.actors.set(i, a))
  pure def finish(p: PubState, i: int): PubState =
    { ...setActor(p, i, idlePublisher), lock: if (p.lock == i) 0 else p.lock }

  // Every PG write increments the actual row generation, including Begin over
  // a previous publishing row. Only persisted phase changes are export edges.
  pure def writeRow(p: PubState, status: str, owner: int): PubState = {
    val edge = (p.status, status)
    val changed = p.status != status
    val valid = if (p.status == "absent") PUB_INITIAL.contains(status)
                else PUB_TRANSITIONS.contains(edge)
    {
      ...p, status: status, generation: p.generation + 1, beginOwner: owner,
      ghost: {
        ...p.ghost,
        edgesOk: p.ghost.edgesOk and (not(changed) or valid),
        edges: if (changed and p.status != "absent") p.ghost.edges.union(Set(edge))
               else p.ghost.edges
      }
    }
  }

  // Fenced failure keeps the served PG/search pointer and the pending request.
  pure def failRound(p: PubState, i: int, a: Publisher): PubState =
    finish(if (cas(p, a)) writeRow(p, "failed", 0) else p, i)

  pure def writeSnapshot(p: PubState, i: int, g: int, s: Snapshot): PubState = {
    val hasDirectory = p.snapshots.keys().contains(g)
    val creator = if (hasDirectory) p.snapshots.get(g).owner else i
    val immutable = if (linked(p, g)) {
      val old = p.snapshots.get(g)
      s.with("grace", old.grace) == old
    } else true
    val signed = not(s.sealed) or p.actors.get(i).phase == "signed"
    val sourced = if (hasDirectory) {
      val old = p.snapshots.get(g)
      s.inputs == old.inputs and s.withdrawals == old.withdrawals and s.policy == old.policy
    } else freshInputs(p, s) and freshPolicy(p, s)
    {
      ...p, snapshots: p.snapshots.put(g, s),
      ghost: {
        ...p.ghost,
        sealedOk: p.ghost.sealedOk and immutable and signed,
        sourceOk: p.ghost.sourceOk and sourced,
        fenceOk: p.ghost.fenceOk and creator == i and s.owner == i
      }
    }
  }

  // Recover/Flip re-read PG and update current in one volume-lock section.
  // GC has the same lock, so there is no interleaving between the read and rename.
  pure def linkCurrent(p: PubState, g: int): PubState =
    {
      ...p, current: g,
      ghost: {
        ...p.ghost, currentFloor: g,
        monotone: p.ghost.monotone and g >= p.ghost.currentFloor
      }
    }

  pure def gcSafe(p: PubState, g: int): bool =
    g < p.generation and g != p.pg and g != p.current and p.snapshots.get(g).grace == 0
  pure def canGc(p: PubState, g: int, c: Config): bool =
    if (p.snapshots.keys().contains(g))
      g != p.pg and g != p.current and p.snapshots.get(g).grace == 0 and
      (g < p.generation or c.bugs.contains("gc_ignores_inflight"))
    else false
  pure def canAge(p: PubState): bool =
    p.snapshots.keys().exists(g => p.snapshots.get(g).grace > 0)
  pure def age(p: PubState): PubState =
    if (canAge(p)) p.with("snapshots", p.snapshots.keys().mapBy(g => {
      val s = p.snapshots.get(g)
      s.with("grace", decay(s.grace))
    })) else p

  pure def canPub(p: PubState, e: Event, c: Config): bool =
    if (e.kind == "EnvImport") ids.contains(e.j) and not(p.inputs.contains(e.j))
    else if (e.kind == "PolicyChange") requested(p) > 0 and p.policy == 0 and not(withdrawn(p))
    // Each import supplies a single generation for a distinct architecture.
    // Withdraw one of its published inputs; same-generation repeats coalesce.
    else if (e.kind == "Withdraw") p.pgInputs.contains(e.j) and not(p.withdrawals.contains(e.j))
    else if (e.kind == "Tick") canAge(p)
    else if (e.kind == "Redeliver") requested(p) > 0 and not(withdrawn(p)) and not(p.pending)
    else if (not(ids.contains(e.i))) false
    else {
      val a = p.actors.get(e.i)
      val phase = a.phase
      val earlyFlip = c.bugs.contains("flip_before_switch")
      if (e.kind == "RestartPub") phase == "down"
      else if (phase == "down") false
      else if (e.kind == "CrashPub") true
      else if (e.kind == "Acquire")
        p.lock == 0 and (phase == "idle" or phase == "needsRecover") and
        (p.pending or not(converged(p)) or phase == "needsRecover")
      else if (e.kind == "RecoverPub") phase == "acquired" or phase == "needsRecover"
      else if (e.kind == "LockLoss") p.lock == e.i
      else if (e.kind == "Begin") phase == "ready" and needsBuild(p)
      else if (e.kind == "Stage") phase == "begun"
      else if (e.kind == "Meta") phase == "staged"
      else if (e.kind == "SignMeta") phase == "meta"
      else if (e.kind == "Seal") phase == "signed"
      else if (e.kind == "Switch") phase == (if (earlyFlip) "preflipped" else "sealed")
      else if (e.kind == "SwitchIncomplete")
        if (phase == "sealed" and canSwitch(p, a, c)) not(p.snapshots.get(a.generation).projected)
        else false
      else if (e.kind == "Flip") phase == "switched" or (earlyFlip and phase == "sealed")
      else if (e.kind == "Ack") phase == "flipped" or (phase == "ready" and not(needsBuild(p)))
      else if (e.kind == "Fail") building(a)
      else if (e.kind == "Unpublish") Set("publishing", "published", "failed").contains(p.status)
      else if (e.kind == "GC") canGc(p, e.j, c)
      else false
    }

  pure def pubNext(p: PubState, e: Event, c: Config): PubState =
    if (e.kind == "EnvImport")
      { ...p, inputs: p.inputs.union(Set(e.j)), pending: true, unpublished: false }
    else if (e.kind == "PolicyChange") { ...p, policy: 1, pending: true }
    else if (e.kind == "Withdraw")
      { ...p, withdrawals: p.withdrawals.union(Set(e.j)), pending: true }
    else if (e.kind == "Tick") age(p)
    // Redelivery can reopen an acknowledged demand but cannot force a rebuild
    // if PG already covers it. An unacknowledged request needs no reinsertion.
    else if (e.kind == "Redeliver") p.with("pending", true)
    else {
      val i = e.i
      val a = p.actors.get(i)
      val g = a.generation
      if (e.kind == "Acquire")
        // P0: advisory::session_lock("publish", prp)
        setActor(p.with("lock", i), i, idlePublisher.with("phase", "acquired"))
      else if (e.kind == "RecoverPub") {
        // P1: OBSR-22 recovery reconciles the symlink without any PG write.
        // Restart may reconcile with only the volume lock: an advisory holder
        // stalled before SignMeta must not block repair of a committed change.
        val recovered = if (c.bugs.contains("pg_first_no_recover")) p else linkCurrent(p, p.pg)
        if (a.phase == "acquired" and recovered.pending)
          setActor(recovered, i, a.with("phase", "ready"))
        else finish(recovered, i)
      } else if (e.kind == "Begin") {
        // P2: PgPublishedRepos::begin can supersede an in-flight generation.
        val begun = writeRow(p, "publishing", i)
        setActor(begun, i, { ...idlePublisher, phase: "begun", generation: begun.generation })
      } else if (e.kind == "Stage") {
        // P3: stage in this generation's unique temporary directory.
        // Generation models generation+nonce without PITR in this protocol.
        val packages = p.inputs.exclude(p.withdrawals)
        val companionSources = if (c.bugs.contains("withdraw_keeps_companion")) p.inputs else packages
        val companions = companionSources.intersect(Set(2))
        val dir = {
          owner: i, inputs: p.inputs, withdrawals: p.withdrawals, policy: p.policy,
          sealed: false, projected: false, committed: false, grace: GRACE_TICKS
        }
        // Check the concrete projection before discarding it. Later writes
        // preserve provenance, and GC must not erase a source violation.
        val projectionOk = packages == snapshotPackages(dir) and companions == snapshotCompanions(dir)
        val staged = writeSnapshot(p, i, g, dir)
        val stagedWithProvenance = staged.with("ghost",
          staged.ghost.with("sourceOk", staged.ghost.sourceOk and projectionOk))
        setActor(stagedWithProvenance, i, a.with("phase", "staged"))
      } else if (e.kind == "Meta")
        // P4: OBSR-22 generates repository metadata.
        // GC can remove a superseded temporary directory; release the session.
        if (p.snapshots.keys().contains(g)) setActor(p, i, a.with("phase", "meta"))
        else finish(p, i)
      else if (e.kind == "SignMeta")
        // P5: SignService succeeds; the caller gates this on signer availability.
        // Fail from meta models a failed RPC without recording a signature.
        if (p.snapshots.keys().contains(g)) setActor(p, i, a.with("phase", "signed"))
        else finish(p, i)
      else if (e.kind == "Seal") {
        // P6: fsync the tree, rename it, then fsync the containing directory.
        if (p.snapshots.keys().contains(g)) {
          val sealed = writeSnapshot(p, i, g, { ...p.snapshots.get(g), sealed: true, grace: GRACE_TICKS })
          setActor(sealed, i, a.with("phase", "sealed"))
        } else finish(p, i)
      } else if (Set("Switch", "SwitchIncomplete").contains(e.kind)) {
        // P7: commit the staged batch without changing what is served. A later
        // input/policy recheck may reject the round and leave that batch hidden.
        // SwitchIncomplete models no batch having been staged for this snapshot.
        val prepared = if (e.kind == "Switch" and canStageProjection(p, a, c))
          p.with("snapshots", p.snapshots.set(g, p.snapshots.get(g).with("projected", true)))
        else p
        if (canSwitch(prepared, a, c)) {
          val dir = prepared.snapshots.get(g)
          // For both policy paths, require completeness in the same transaction
          // as the fenced PG switch, the sole commit point for serving/search.
          if (dir.projected or c.bugs.contains("switch_without_projection")) {
            val switched = writeRow(prepared, "published", 0)
            val after = { ...switched, pg: g, pgInputs: dir.inputs, pgApplied: dir.withdrawals,
              pgPolicy: dir.policy,
              snapshots: prepared.snapshots.set(g, dir.with("committed", true)),
              ghost: switched.ghost.with("fenceOk",
                p.ghost.fenceOk and cas(p, a) and p.beginOwner == i and freshPolicy(p, dir))
            }
            val phase = if (a.phase == "preflipped") "flipped" else "switched"
            setActor(after, i, { ...a, phase: phase, target: g })
          } else failRound(prepared, i, a)
        } else finish(prepared, i)
      } else if (e.kind == "Flip") {
        // P8: OBSR-22 replaces current using a temporary symlink + rename,
        // or removes current for a null PG pointer, then fsyncs the directory.
        if (a.phase == "sealed") setActor(linkCurrent(p, g), i, a.with("phase", "preflipped"))
        else {
          val target = if (c.bugs.contains("flip_unlocked")) a.target else p.pg
          setActor(linkCurrent(p, target), i, a.with("phase", "flipped"))
        }
      } else if (e.kind == "Ack") {
        // P9: demand can change again between a successful Switch and Ack.
        val satisfied = covered(p) or c.bugs.contains("ack_without_check") or
          (c.bugs.contains("ack_ignores_policy") and p.inputs.subseteq(p.pgInputs) and withdrawalsCovered(p))
        finish(p.with("pending", p.pending and not(satisfied)), i)
      } else if (e.kind == "GC") {
        // P10: under the volume lock, rename into .trash before recursive
        // deletion. The rename is the modeled instant of directory removal.
        val generation = e.j
        val kept = p.snapshots.keys().exclude(Set(generation))
        {
          ...p, snapshots: kept.mapBy(x => p.snapshots.get(x)),
          ghost: p.ghost.with("gcOk", p.ghost.gcOk and gcSafe(p, generation))
        }
      } else if (e.kind == "Fail") failRound(p, i, a)
      else if (e.kind == "Unpublish") {
        // PgPublishedRepos::unpublish compares the just-read generation.
        // Like Switch, it changes only PG; Flip or Recover updates current.
        val unpublished = writeRow(p, "unpublished", 0)
        setActor({
          ...unpublished, pg: 0, pgInputs: Set(), pending: false, unpublished: true,
          withdrawals: Set(), pgApplied: Set(), pgPolicy: 0,
          ghost: unpublished.ghost.with("currentFloor", 0)
        }, i, idlePublisher.with("phase", "switched"))
      } else if (e.kind == "LockLoss")
        // terminate_advisory_lock_holder only revokes the actual advisory lock.
        p.with("lock", 0)
      else if (e.kind == "CrashPub")
        setActor(finish(p, i), i, idlePublisher.with("phase", "down"))
      else if (e.kind == "RestartPub") {
        val phase = if (c.bugs.contains("pg_first_no_recover")) "idle" else "needsRecover"
        setActor(p, i, idlePublisher.with("phase", phase))
      } else p
    }

  pure def ps1(p: PubState): bool =
    p.ghost.sealedOk and (p.current == 0 or committed(p, p.current)) and
      (if (p.pg == 0) p.pgInputs == Set() and p.pgApplied == Set() and p.pgPolicy == 0
       else if (committed(p, p.pg)) {
         val dir = p.snapshots.get(p.pg)
         p.pgInputs == dir.inputs and p.pgApplied == dir.withdrawals and p.pgPolicy == dir.policy
       } else false)
  pure def ps2Pub(p: PubState): bool = p.ghost.sourceOk and p.snapshots.keys().forall(g => {
    val s = p.snapshots.get(g)
    s.inputs.subseteq(p.inputs) and s.withdrawals.subseteq(s.inputs) and
      (not(s.projected) or s.sealed)
  })
  pure def ps4(p: PubState): bool = p.ghost.fenceOk
  pure def ps5(p: PubState): bool = p.ghost.gcOk
  pure def ps6(p: PubState): bool = p.ghost.monotone
  pure def ps7(p: PubState): bool = {
    val repair = ids.exists(i =>
      Set("switched", "acquired", "down", "needsRecover").contains(p.actors.get(i).phase))
    val demand = withdrawn(p) or covered(p) or p.pending
    (converged(p) or repair) and demand
  }
  pure def ps8Pub(p: PubState): bool = p.ghost.edgesOk
  pure def pubEdges(p: PubState): Set[(str, str)] = p.ghost.edges
}
