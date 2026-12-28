module worker_relation {
  import lifecycle.* from "./lifecycle"

  const PROFILE: str
  const BUG: str
  var s: State

  // The two-slot TLC slice interleaves both slots and the supervisor with
  // one assignment per slot. The one-slot slice explores reuse, timers,
  // older generations and persistence; simulation combines both axes.
  pure val globalEvents = Set(
    "Stutter", "Tick", "Check", "Close", "Eof", "Retry", "Welcome", "TokenExpired",
    "Disconnect", "SendFailure", "Heartbeat", "Ready", "Withdraw",
    "AdminDrain", "HostDrain", "Signal", "Upgrade", "Recover")
  pure val slotEvents = Set(
    "Assign", "SaveFailure", "Started", "ReportStart", "Finish", "Unschedulable",
    "Expire", "CancelDiscard", "Queue", "Retire",
    "OldSessionReceipt", "OldAttemptReceipt", "OldLeaseReceipt")

  pure def inProfile(p: State, e: Event, profile: str): bool =
    if (profile == "sim") true
    else if (profile == "live") Set(
      "Stutter", "Tick", "Check", "Close", "Eof", "Retry", "Welcome", "TokenExpired",
      "Disconnect", "SendFailure", "Ready", "Withdraw", "AdminDrain", "HostDrain",
      "Signal", "Upgrade", "Assign", "Finish", "Queue", "Receipt", "Resume", "Expire"
    ).contains(e.kind) and (e.kind != "Assign" or slot(p, e.slot).attempt == 0)
    else if (profile == "old") Set(
      "Stutter", "Tick", "Check", "Retry", "Welcome", "TokenExpired", "AdminDrain"
    ).contains(e.kind)
    else if (p.cap == 1) true
    else Set(
      "Stutter", "Tick", "Check", "Close", "Eof", "Retry", "Welcome", "Disconnect",
      "Ready", "Withdraw", "AdminDrain", "HostDrain", "Signal", "Upgrade",
      "Assign", "Finish", "Queue", "Receipt", "Expire", "Resume"
    ).contains(e.kind) and (e.kind != "Assign" or slot(p, e.slot).attempt == 0)

  pure val globalCandidates = globalEvents.map(kind => act(kind))
  pure def slotCandidates(p: State, i: int): Set[Event] = {
    val x = slot(p, i)
    slotEvents.map(kind => at(kind, i)).union(Set(
      grant("Receipt", i, x.generation), grant("ForgetFailure", i, x.generation),
      grant("Renew", i, x.generation), grant("Renew", i, 2), grant("Resume", i, 2),
      grant("PersistLeaseFailure", i, 2)))
  }
  pure def candidates(p: State): Set[Event] =
    globalCandidates.union(indexes(p).map(i => slotCandidates(p, i)).flatten())

  action init = {
    nondet shape = (if (Set("live", "old").contains(PROFILE)) Set((1, false))
      else if (PROFILE == "safety") Set((1, false), (1, true), (2, false))
      else Set((1, false), (1, true), (2, false), (2, true))).oneOf()
    s' = initial(shape._1, shape._2)
  }
  action do(e: Event): bool = all {
    inProfile(s, e, PROFILE), can(s, e),
    s' = advance(s, e, BUG),
  }
  action LocalTurn = if (s.mode == "Closing") do(act("Close")) else do(act("Check"))
  action Tick = do(act("Tick"))
  action step = {
    nondet e = candidates(s).filter(e => inProfile(s, e, PROFILE) and can(s, e)).oneOf()
    do(e)
  }
  // Sample one source at a time (supervisor or slot runner). Every event
  // remains selectable, without filtering both slots on every trial.
  action simStep =
    if (s.mode == "Exited")
      any { do(act("Recover")), s' = s }
    else {
      nondet i = indexes(s).union(Set(0)).oneOf()
      val group =
        if (s.mode == "Closing") Set(act("Close"), act("Eof"), act("Tick"))
        else if (i == 0) globalCandidates
        else slotCandidates(s, i)
      nondet e = group.filter(e => can(s, e)).union(Set(act("Stutter"))).oneOf()
      if (e.kind == "Stutter") s' = s else do(e)
    }
  invariant safety = safetyOf(s)
  temporal localProgress = weakFair(LocalTurn, s) and weakFair(Tick, s)
  temporal emptyDrainExits = always((s.mode == "Draining" and occupied(s) == 0)
    implies eventually(s.mode == "Exited"))
  temporal liveness = localProgress implies emptyDrainExits

  observation obsEmptyDrain = s.mode == "Draining" and occupied(s) == 0
  observation obsOneBusyDrain = s.mode == "Draining" and occupied(s) == 1
  observation obsTwoBusyDrain = s.mode == "Draining" and occupied(s) == 2
  observation obsQueuedDuringDrain = s.mode == "Draining" and s.first.queued
  observation obsReconnectDuringDrain = s.mode == "Draining" and online(s) and s.session == 2
  observation obsResumedDuringDrain = s.mode == "Draining" and s.first.lease == "Held"
    and s.first.generation == 2 and s.session == 2
  observation obsHostExit = s.mode == "Exited" and s.source == "Host"
  observation obsSecondSignal = s.mode == "Grace" and s.signalled and s.timer == 0 and s.token == 3
  observation obsReporting = s.mode == "Reporting"
  observation obsDiscarding = s.mode == "Discarding"
  observation obsHandshakeUpgrade = s.link == "Handshake" and s.upgrading
  observation obsPreserving = s.mode == "Preserving" and occupied(s) > 0
  observation obsRecovered = s.restarted and s.first.work == "Running" and s.first.lease == "Awaiting"
  observation obsKubeRejection = s.kube and s.first.work == "Unschedulable" and s.first.lease == "Rejected"
}

module worker_safety {
  import worker_relation(PROFILE = "safety", BUG = "none").*
}

module worker_live {
  import worker_relation(PROFILE = "live", BUG = "none").*
}

module worker_old_live {
  import worker_relation(PROFILE = "old", BUG = "empty_loop") as M
  action init = M::init
  action step = M::step
  // Require the negative witness to keep returning to the online heartbeat
  // loop, rather than obtaining an unrelated offline stutter counterexample.
  // This extra premise is only used for the old-code negative control.
  temporal liveness = (M::localProgress
    and always(eventually(M::s.link == "Online" and M::s.pulse))
    and always(eventually(M::s.link == "Online" and not(M::s.pulse))))
    implies M::emptyDrainExits
}

module worker_sim {
  import worker_relation(PROFILE = "sim", BUG = "none") as M
  action init = M::init
  action step = M::simStep
  invariant safety = M::safety
  observation obsEmptyDrain = M::obsEmptyDrain
  observation obsOneBusyDrain = M::obsOneBusyDrain
  observation obsTwoBusyDrain = M::obsTwoBusyDrain
  observation obsQueuedDuringDrain = M::obsQueuedDuringDrain
  observation obsReconnectDuringDrain = M::obsReconnectDuringDrain
  observation obsResumedDuringDrain = M::obsResumedDuringDrain
  observation obsHostExit = M::obsHostExit
  observation obsSecondSignal = M::obsSecondSignal
  observation obsReporting = M::obsReporting
  observation obsDiscarding = M::obsDiscarding
  observation obsHandshakeUpgrade = M::obsHandshakeUpgrade
  observation obsPreserving = M::obsPreserving
  observation obsRecovered = M::obsRecovered
  observation obsKubeRejection = M::obsKubeRejection
}

module worker_export {
  import lifecycle.* from "./lifecycle"
  type TransitionTable = { machine: str, states: Set[str], initial: Set[str], transitions: Set[(str, str)] }
  var transitionTables: List[TransitionTable]
  action init = transitionTables' = List(
    { machine: "worker_mode", states: MODES, initial: MODE_INITIAL, transitions: MODE_TRANSITIONS },
    { machine: "worker_slot", states: SLOT_STATES, initial: SLOT_INITIAL, transitions: SLOT_TRANSITIONS })
  action step = transitionTables' = transitionTables
}

module worker_mutation {
  import lifecycle.* from "./lifecycle"
  const BUG: str
  const PATH: List[Event]
  var s: State
  var index: int
  action init = all { s' = initial(1, false), index' = 0 }
  action step = all {
    index < PATH.length(),
    can(s, PATH.nth(index)),
    s' = advance(s, PATH.nth(index), BUG),
    index' = index + 1,
  }
  invariant safety = safetyOf(s)
}

module worker_mutation_paths {
  import lifecycle.* from "./lifecycle"
  pure val emptyLoop = List(act("Welcome"), act("AdminDrain"), act("Check"))
  pure val clearOnQueue = List(act("Welcome"), at("Assign", 1), act("HostDrain"), at("Finish", 1), at("Queue", 1))
  pure val resetMode = List(act("Welcome"), at("Assign", 1), act("HostDrain"), act("Disconnect"),
    act("Retry"), act("Welcome"))
}
module worker_bug_empty_loop {
  import worker_mutation_paths.emptyLoop
  import worker_mutation(BUG = "empty_loop", PATH = emptyLoop).*
}
module worker_bug_clear_on_queue {
  import worker_mutation_paths.clearOnQueue
  import worker_mutation(BUG = "clear_on_queue", PATH = clearOnQueue).*
}
module worker_bug_reset_mode {
  import worker_mutation_paths.resetMode
  import worker_mutation(BUG = "reset_mode", PATH = resetMode).*
}
