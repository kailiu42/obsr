module publish_bounds {
  import protocol_types.* from "./types"
  pure val TLC: Config = { bugs: Set(), multi: false, budget: 3 }
  pure val SIM: Config = { bugs: Set(), multi: true, budget: 5 }
}

module publish_core {
  import protocol_types.* from "./types"
  import signing.* from "./sign"
  import publishing.* from "./repo"
  export protocol_types.*
  export signing.*
  export publishing.*

  pure def event(k: str, i: int, j: int): Event = { kind: k, i: i, j: j }
  pure def at(k: str, i: int): Event = event(k, i, 1)
  pure def env(j: int): Event = event("EnvImport", 1, j)
  pure def withdrawal(j: int): Event = event("Withdraw", 1, j)
  pure val policyChange = at("PolicyChange", 1)
  pure val crashes = Set("SignCrash", "CrashPub", "SignerCrash")
  pure val disruptions = Set("LockLoss", "Redeliver", "BackendError", "SignerDown",
    "Fail", "SwitchIncomplete", "CancelJob", "Unpublish", "Defer")
  type Faults = { count: int, defers: int, seen: Set[str] }
  pure val clean: Faults = { count: 0, defers: 0, seen: Set() }
  pure def faultsSpent(f: Faults): int = f.count + f.defers + f.seen.size()
  pure def allowed(f: Faults, k: str, c: Config): bool =
    if (crashes.contains(k) or disruptions.contains(k))
      faultsSpent(f) < c.budget and
        (if (crashes.contains(k)) f.count < 2 else k == "Defer" or not(f.seen.contains(k)))
    else true
  pure def spend(f: Faults, k: str): Faults =
    if (crashes.contains(k)) f.with("count", f.count + 1)
    else if (k == "Defer") f.with("defers", f.defers + 1)
    else if (disruptions.contains(k)) f.with("seen", f.seen.union(Set(k)))
    else f

  // Stateless signer: a process crash and service outage both remove one
  // endpoint. Only the former spends the shared two-crash allowance.
  pure def rpc(e: Event): Event = if (e.kind == "SignerCrash") at("SignerDown", e.i) else e
  pure val jobActions = Set("Reap", "CancelJob", "Import")
  pure val executorActions = Set("Prepare", "SignParams", "SignDigest", "WriteBack",
    "Complete", "CompleteFail", "Obsolete", "Defer", "Renew", "SignCrash", "SignRestart", "SignRecover", "BackendError",
    "SignerDown", "SignerCrash", "SignerUp")
  pure val publisherActions = Set("Acquire", "RecoverPub", "Begin", "Stage", "Meta",
    "SignMeta", "Seal", "Switch", "SwitchIncomplete", "Flip", "Ack", "LockLoss", "Fail", "Unpublish",
    "Redeliver", "CrashPub", "RestartPub")
  pure def actors(ks: Set[str]): Set[Event] = ks.map(k => ids.map(i => at(k, i))).flatten()
  pure val signEvents = actors(executorActions)
    .union(jobActions.map(k => ids.map(j => event(k, 1, j))).flatten())
    .union(ids.map(i => ids.map(j => event("Claim", i, j))).flatten())
    .union(Set(at("Tick", 1), at("BackendUp", 1)))
  pure val withdrawalEvents = ids.map(j => withdrawal(j))
  pure def pubEvents(p: PubState): Set[Event] = actors(publisherActions)
    .union(ids.map(i => p.snapshots.keys().map(g => event("GC", i, g))).flatten())
    .union(withdrawalEvents)
    .union(Set(at("Tick", 1), env(1), env(2), policyChange))

  type System = { sign: SignState, pub: PubState, faults: Faults }
  pure val initial: System = { sign: signInit, pub: pubInit, faults: clean }
  pure def enabledEvent(x: System, e: Event, c: Config): bool = all {
    allowed(x.faults, e.kind, c),
    e.kind != "SignMeta" or not(metaNeedsSigner(x.pub, e.i)) or signerOk(x.sign),
    canSign(x.sign, rpc(e), c) or canPub(x.pub, e, c),
  }

  // Only successful imports create durable demand. Both countdowns advance
  // on the same Tick, including when one side has no live timer.
  pure def advance(x: System, e: Event, c: Config): System = {
    val s = if (canSign(x.sign, rpc(e), c)) signNext(x.sign, rpc(e), c) else x.sign
    val pe = if (e.kind == "Import" and imported(s) > imported(x.sign)) env(e.j) else e
    val p = if (canPub(x.pub, pe, c)) pubNext(x.pub, pe, c) else x.pub
    { sign: s, pub: p, faults: spend(x.faults, e.kind) }
  }
  pure def safeSign(s: SignState): bool = ps2Sign(s) and ps3(s) and ps8Sign(s) and ps9(s)
  pure def safePub(p: PubState): bool = all {
    p.generation < MAX_GEN, ps1(p), ps2Pub(p), ps4(p), ps5(p), ps6(p), ps7(p), ps8Pub(p),
  }
  pure def safe(x: System): bool = all {
    safeSign(x.sign), safePub(x.pub), imported(x.sign) == requested(x.pub),
  }
}

module publish {
  import publish_core.*
  const C: Config
  var x: System
  action init = x' = initial
  action takeEvent(e: Event): bool = all { enabledEvent(x, e, C), x' = advance(x, e, C) }

  // S0..S5: claim -> prepare -> two RPCs -> durable rename -> attempt CAS.
  // No partial signature is publishable. Defer returns a live claim without
  // spending a retry; Reap counts expired claims. Both preserve valid files.
  action Claim = { nondet i = ids.oneOf() nondet j = ids.oneOf() takeEvent(event("Claim", i, j)) }
  action Prepare = { nondet i = ids.oneOf() takeEvent(at("Prepare", i)) }
  action SignParams = { nondet i = ids.oneOf() takeEvent(at("SignParams", i)) }
  action SignDigest = { nondet i = ids.oneOf() takeEvent(at("SignDigest", i)) }
  action WriteBack = { nondet i = ids.oneOf() takeEvent(at("WriteBack", i)) }
  action Complete = { nondet i = ids.oneOf() takeEvent(at("Complete", i)) }
  action CompleteFail = { nondet i = ids.oneOf() takeEvent(at("CompleteFail", i)) }
  action Obsolete = { nondet i = ids.oneOf() takeEvent(at("Obsolete", i)) }
  action Defer = { nondet i = ids.oneOf() takeEvent(at("Defer", i)) }
  action Renew = { nondet i = ids.oneOf() takeEvent(at("Renew", i)) }
  action Reap = { nondet j = ids.oneOf() takeEvent(event("Reap", 1, j)) }
  action Import = { nondet j = ids.oneOf() takeEvent(event("Import", 1, j)) }
  action CancelJob = { nondet j = ids.oneOf() takeEvent(event("CancelJob", 1, j)) }
  action SignCrash = { nondet i = ids.oneOf() takeEvent(at("SignCrash", i)) }
  action SignRestart = { nondet i = ids.oneOf() takeEvent(at("SignRestart", i)) }
  action SignRecover = { nondet i = ids.oneOf() takeEvent(at("SignRecover", i)) }
  action SignerCrash = { nondet i = ids.oneOf() takeEvent(at("SignerCrash", i)) }
  action SignerDown = { nondet i = ids.oneOf() takeEvent(at("SignerDown", i)) }
  action SignerUp = { nondet i = ids.oneOf() takeEvent(at("SignerUp", i)) }
  action BackendError = { nondet i = ids.oneOf() takeEvent(at("BackendError", i)) }
  action BackendUp = takeEvent(at("BackendUp", 1))

  // P0..P10: advisory lock, reconcile, begin, stage in <g>-<nonce>, metadata,
  // sign, seal, stage search and require completeness in the PG generation
  // CAS (sole commit), flip, acknowledge, collect.
  // Flip/RecoverPub re-read PG under the same volume lock as GC; never replay
  // a cached target. Restart abandons staging and starts a new generation.
  action Acquire = { nondet i = ids.oneOf() takeEvent(at("Acquire", i)) }
  action RecoverPub = { nondet i = ids.oneOf() takeEvent(at("RecoverPub", i)) }
  action Begin = { nondet i = ids.oneOf() takeEvent(at("Begin", i)) }
  action Stage = { nondet i = ids.oneOf() takeEvent(at("Stage", i)) }
  action Meta = { nondet i = ids.oneOf() takeEvent(at("Meta", i)) }
  action SignMeta = { nondet i = ids.oneOf() takeEvent(at("SignMeta", i)) }
  action Seal = { nondet i = ids.oneOf() takeEvent(at("Seal", i)) }
  action Switch = { nondet i = ids.oneOf() takeEvent(at("Switch", i)) }
  action SwitchIncomplete = { nondet i = ids.oneOf() takeEvent(at("SwitchIncomplete", i)) }
  action Flip = { nondet i = ids.oneOf() takeEvent(at("Flip", i)) }
  action Ack = { nondet i = ids.oneOf() takeEvent(at("Ack", i)) }
  action GC = { nondet i = ids.oneOf() nondet g = x.pub.snapshots.keys().oneOf() takeEvent(event("GC", i, g)) }
  action LockLoss = { nondet i = ids.oneOf() takeEvent(at("LockLoss", i)) }
  action Fail = { nondet i = ids.oneOf() takeEvent(at("Fail", i)) }
  action Unpublish = { nondet i = ids.oneOf() takeEvent(at("Unpublish", i)) }
  action Withdraw = { nondet j = ids.oneOf() takeEvent(withdrawal(j)) }
  action PolicyChange = takeEvent(policyChange)
  action Redeliver = { nondet i = ids.oneOf() takeEvent(at("Redeliver", i)) }
  action CrashPub = { nondet i = ids.oneOf() takeEvent(at("CrashPub", i)) }
  action RestartPub = { nondet i = ids.oneOf() takeEvent(at("RestartPub", i)) }
  action Tick = takeEvent(at("Tick", 1))
  action Idle = x' = x
  action step = any {
    Claim, Prepare, SignParams, SignDigest, WriteBack, Complete, CompleteFail, Obsolete, Defer, Renew, Reap, Import,
    SignCrash, SignRestart, SignRecover, SignerCrash, SignerUp, SignerDown,
    BackendError, BackendUp, CancelJob, Acquire, RecoverPub, Begin, Stage, Meta,
    SignMeta, Seal, Switch, SwitchIncomplete, Flip, Ack, GC, LockLoss, Fail, Unpublish, Withdraw, PolicyChange, Redeliver,
    CrashPub, RestartPub, Tick, Idle,
  }
  invariant safety = safe(x)
  observation allEdgesCovered = signEdges(x.sign).size() == 6 and pubEdges(x.pub).size() == 8
  temporal fair = all {
    weakFair(Claim, x), weakFair(Prepare, x), weakFair(SignParams, x), weakFair(SignDigest, x),
    weakFair(WriteBack, x), weakFair(Complete, x), weakFair(Obsolete, x), weakFair(Reap, x), weakFair(Import, x),
    weakFair(SignRestart, x), weakFair(SignRecover, x), weakFair(SignerUp, x), weakFair(Tick, x),
    weakFair(Acquire, x), weakFair(RecoverPub, x), weakFair(Begin, x), weakFair(Stage, x),
    weakFair(Meta, x), weakFair(SignMeta, x), weakFair(Seal, x), weakFair(Switch, x),
    weakFair(Flip, x), weakFair(Ack, x), weakFair(RestartPub, x), weakFair(GC, x),
  }
  temporal pL1 = fair implies eventually(always(converged(x.pub)))
  temporal pL2 = (fair and eventually(always(signerOk(x.sign)))) implies ids.forall(v =>
    always((imported(x.sign) == v) implies eventually(visible(x.pub) >= v or withdrawn(x.pub))))
  temporal pL3 = (fair and eventually(always(signerOk(x.sign)))) implies eventually(always(terminal(x.sign)))
  temporal pL4 = (fair and eventually(always(signerOk(x.sign)))) implies ids.forall(j =>
    always(x.pub.withdrawals.contains(j) implies eventually(x.pub.pgApplied.contains(j) or withdrawn(x.pub))))
  temporal pL5 = (fair and eventually(always(signerOk(x.sign)))) implies
    always(x.pub.policy == 1 implies eventually(x.pub.pgPolicy == 1 or withdrawn(x.pub)))
  temporal liveness = all { pL1, pL2, pL3, pL4, pL5 }
}

module publish_tlc {
  import publish_bounds.TLC
  import publish(C = TLC).*
}
module publish_sim {
  import publish_bounds.SIM
  import publish(C = SIM).*
}
module publish_export {
  import publish_schema as schema from "./schema"
  var transitionTables: List[schema::TransitionTable]
  action init = transitionTables' = schema::transitionTables
  action step = transitionTables' = transitionTables
}

// Mutation search follows short schedules of ordinary events. No injected
// states: every prefix is checked against the same guards as the MBT actions.
module schedules {
  import publish_core.*
  import publish_bounds.TLC
  pure def seqFor(i: int, kinds: List[str]): List[Event] =
    kinds.foldl([], (es, k) => es.append(at(k, i)))
  pure def digest(i: int, j: int): List[Event] = [event("Claim", i, j)]
    .concat(seqFor(i, ["Prepare", "SignParams", "SignDigest"]))
  pure def signedImport(j: int): List[Event] = (if (hasCompanions(j)) [event("Claim", 1, j)]
    else digest(1, j)).concat([at("WriteBack", 1), at("Complete", 1), event("Import", 1, j)])
  pure def beginAt(i: int): List[Event] = seqFor(i, ["Acquire", "RecoverPub", "Begin"])
  pure def sealAt(i: int): List[Event] =
    beginAt(i).concat(seqFor(i, ["Stage", "Meta", "SignMeta", "Seal"]))
  pure def flipAt(i: int): List[Event] = sealAt(i).concat(seqFor(i, ["Switch", "Flip"]))
  pure val sealedOne = signedImport(1).concat(sealAt(1))
  pure val switchedOne = sealedOne.append(at("Switch", 1))
  pure val collectOne = [at("Tick", 1), event("GC", 2, 1)]
  pure val noCas = sealedOne.append(at("LockLoss", 1)).concat(beginAt(2)).append(at("Switch", 1))
  pure val noRecover = switchedOne.concat(seqFor(1, ["CrashPub", "RestartPub"]))
  pure val earlyFlip = sealedOne.concat(seqFor(1, ["Flip", "LockLoss"]))
    .concat(seqFor(2, ["Acquire", "RecoverPub"]))
  pure val unlocked = switchedOne.append(at("LockLoss", 1)).concat(signedImport(2))
    .concat(flipAt(2)).concat(collectOne).append(at("Flip", 1))
  pure val earlyGc = sealedOne.concat(collectOne).append(at("Switch", 1))
  pure val earlyComplete = digest(1, 1).concat(seqFor(1, ["Complete", "Import"]))
  pure val failOpen = seqFor(1, ["Claim", "Prepare", "SignParams", "BackendError",
    "WriteBack", "Complete", "Import"])
  pure val earlyAck = signedImport(1).concat(flipAt(1)).concat(signedImport(2)).append(at("Ack", 1))
  pure val chargedDefer = seqFor(1, ["Claim", "Defer", "Claim", "Tick", "Tick", "Reap"])
  pure val reassignedClaim = seqFor(1, ["Claim", "Tick", "Tick", "Reap"]).append(event("Claim", 2, 1))
  pure val unfencedDefer = reassignedClaim.concat([at("CompleteFail", 2), at("Defer", 1)])
  pure val winningOutputs = [event("Claim", 1, 2)].concat(seqFor(1, ["Tick", "Tick"]))
    .append(event("Reap", 1, 2)).append(event("Claim", 2, 2))
    .concat(seqFor(1, ["WriteBack", "Complete"])).concat(seqFor(2, ["WriteBack", "Complete"]))
    .append(event("Import", 1, 2))
  pure val stalePolicy = sealedOne.concat([policyChange, at("Switch", 1)])
  pure val policyAck = switchedOne.concat([at("Flip", 1), policyChange, at("Ack", 1)])
  pure val orphanCompanion = signedImport(2).concat(flipAt(1)).append(at("Ack", 1))
    .append(withdrawal(2)).concat(beginAt(2)).append(at("Stage", 2))

  type Trace = { last: System, legal: bool }
  pure def replay(c: Config, path: List[Event]): Trace =
    path.foldl({ last: initial, legal: true }, (t, e) =>
      if (t.legal and enabledEvent(t.last, e, c))
        { last: advance(t.last, e, c), legal: true }
      else t.with("legal", false))
  pure def broken(b: str): Config = TLC.with("bugs", Set(b))
}

module mutation {
  import publish_core.*
  import schedules.*
  const BUG: str
  const PATH: List[Event]
  var x: System
  var index: int
  action init = all { x' = initial, index' = 0 }
  action step = all {
    index < PATH.length(),
    enabledEvent(x, PATH.nth(index), broken(BUG)),
    x' = advance(x, PATH.nth(index), broken(BUG)),
    index' = index + 1,
  }
  invariant safety = safe(x)
}
module publish_bug_switch_no_cas {
  import schedules.noCas
  import mutation(BUG = "switch_no_cas", PATH = noCas).*
}
module publish_bug_pg_first_no_recover {
  import schedules.noRecover
  import mutation(BUG = "pg_first_no_recover", PATH = noRecover).*
}
module publish_bug_flip_before_switch {
  import schedules.earlyFlip
  import mutation(BUG = "flip_before_switch", PATH = earlyFlip).*
}
module publish_bug_flip_unlocked {
  import schedules.unlocked
  import mutation(BUG = "flip_unlocked", PATH = unlocked).*
}
module publish_bug_gc_ignores_inflight {
  import schedules.earlyGc
  import mutation(BUG = "gc_ignores_inflight", PATH = earlyGc).*
}
module publish_bug_complete_before_writeback {
  import schedules.earlyComplete
  import mutation(BUG = "complete_before_writeback", PATH = earlyComplete).*
}
module publish_bug_fail_open {
  import schedules.failOpen
  import mutation(BUG = "fail_open", PATH = failOpen).*
}
module publish_bug_ack_without_check {
  import schedules.earlyAck
  import mutation(BUG = "ack_without_check", PATH = earlyAck).*
}
module publish_bug_defer_charges_budget {
  import schedules.chargedDefer
  import mutation(BUG = "defer_charges_budget", PATH = chargedDefer).*
}
module publish_bug_defer_unfenced {
  import schedules.unfencedDefer
  import mutation(BUG = "defer_unfenced", PATH = unfencedDefer).*
}
module publish_bug_import_uncommitted_outputs {
  import schedules.winningOutputs
  import mutation(BUG = "import_uncommitted_outputs", PATH = winningOutputs).*
}
module publish_bug_switch_old_policy {
  import schedules.stalePolicy
  import mutation(BUG = "switch_old_policy", PATH = stalePolicy).*
}
module publish_bug_ack_ignores_policy {
  import schedules.policyAck
  import mutation(BUG = "ack_ignores_policy", PATH = policyAck).*
}
module publish_bug_withdraw_keeps_companion {
  import schedules.orphanCompanion
  import mutation(BUG = "withdraw_keeps_companion", PATH = orphanCompanion).*
}
