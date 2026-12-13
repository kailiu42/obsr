// Keep the same state path and action names as the random replay driver.
module dispatch_mbt {
  import dispatch_bounds.TLC from "./dispatch"
  pure val MBT = TLC.with("attempts", 5)
  import dispatch(BOUNDS = MBT, BUGS = Set()) as dispatch from "./dispatch"

  var pc: int
  var plan: List[str]
  pure val tok = { attempt: 1, lease: 1, worker: 1 }
  pure val cancel = dispatch::message("cancel", tok, "discard")

  action staleFinishInit = all {
    dispatch::init, pc' = 0,
    plan' = ["enqueue", "claim", "assign", "finish", "tick", "tick", "deliverFinish", "kill"]
  }
  action supersedeInit = all {
    dispatch::init, pc' = 0,
    plan' = ["enqueue", "claim", "discard", "cancel", "assign", "supersede", "checkCancel"]
  }
  action reapCancelledInit = all {
    dispatch::init, pc' = 0,
    plan' = ["enqueue", "claim", "kill", "tick", "tick", "reap", "enqueue2", "claim2"]
  }
  def at(name: str): bool = pc < plan.length() and plan[pc] == name
  action advance = all { pc' = pc + 1, plan' = plan }

  action ReplayEnqueue = {
    nondet j = (if (at("enqueue2")) Set(2) else Set(1)).oneOf()
    nondet sign = Set(false).oneOf()
    all { at("enqueue") or at("enqueue2"), dispatch::enqueueAt(j, dispatch::state.epoch, sign), advance }
  }
  action ReplayClaim = {
    nondet j = (if (at("claim2")) Set(2) else Set(1)).oneOf()
    nondet w = Set(1).oneOf()
    all { at("claim") or at("claim2"), dispatch::claimAt(j, 1, w), advance }
  }
  action ReplayReap = {
    nondet j = Set(1).oneOf()
    all { at("reap"), dispatch::reapAt(j, dispatch::state.epoch), advance }
  }
  action ReplayDeliver = {
    nondet j = Set(1).oneOf()
    nondet m = (if (at("assign")) Set(dispatch::message("assign", tok, ""))
      else if (at("deliverFinish")) Set(dispatch::message("finish", tok, ""))
      else Set(cancel)).oneOf()
    all {
      at("assign") or at("deliverFinish") or at("cancel") or at("checkCancel"),
      dispatch::deliverAt(j, m), advance
    }
  }
  // A second cancel, if queued, must be delivered above and fail replay.
  action Idle = all {
    at("checkCancel"), not(dispatch::job(1).messages.contains(cancel)),
    dispatch::state' = dispatch::state, advance
  }
  action Finish = {
    nondet j = Set(1).oneOf()
    all { at("finish"), dispatch::finishAt(j), advance }
  }
  action Tick = all { at("tick"), dispatch::Tick, advance }
  action ReplayCancel = {
    nondet j = Set(1).oneOf()
    nondet mode = (if (at("kill")) Set("kill") else Set("discard")).oneOf()
    all {
      at("kill") or at("discard"),
      dispatch::requestCancelAt(j, dispatch::state.epoch, mode), advance
    }
  }
  action ReplaySupersede = {
    nondet old = Set(1).oneOf()
    nondet replacement = Set(2).oneOf()
    nondet sign = Set(false).oneOf()
    all {
      at("supersede"),
      dispatch::supersedeAt(old, replacement, dispatch::state.epoch, sign), advance
    }
  }
  action replayStep = any {
    ReplayEnqueue, ReplayClaim, ReplayDeliver, Finish, Tick, ReplayCancel, ReplaySupersede, ReplayReap, Idle
  }
}
