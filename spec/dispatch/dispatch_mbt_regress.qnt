// Keep the same state path and action names as the random replay driver.
module dispatch_mbt {
  import dispatch_bounds.TLC from "./dispatch"
  // The retry keeps the original result in flight, then a duplicate reaches
  // the server before a final delayed delivery on the next attempt.
  pure val MBT = TLC.with("attempts", 5).with("resourceRetries", 3).with("duplicates", 2)
  import dispatch(BOUNDS = MBT, BUGS = Set()) as dispatch from "./dispatch"

  var pc: int
  var plan: List[str]
  pure val tok = { attempt: 1, lease: 1, worker: 1 }
  pure val retryTok = { attempt: 2, lease: 2, worker: 1 }
  pure val cancel = dispatch::message("cancel", tok, "discard")
  pure val failed = dispatch::message("commit", tok, "failed")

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
  action resourceRetryInit = all {
    dispatch::init, pc' = 0,
    plan' = ["enqueue", "claim", "assign", "start", "commit", "resourceRetry", "duplicate",
      "reclaim", "staleCommit", "assignRetry", "startRetry", "commitRetry", "deliverRetry"]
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
    all { at("claim") or at("claim2") or at("reclaim"), dispatch::claimAt(j, 1, w), advance }
  }
  action ReplayReap = {
    nondet j = Set(1).oneOf()
    all { at("reap"), dispatch::reapAt(j, dispatch::state.epoch), advance }
  }
  action ReplayDeliver = {
    nondet j = Set(1).oneOf()
    nondet m = (if (at("assign")) Set(dispatch::message("assign", tok, ""))
      else if (at("assignRetry")) Set(dispatch::message("assign", retryTok, ""))
      else if (at("deliverFinish")) Set(dispatch::message("finish", tok, ""))
      else if (at("staleCommit")) Set(failed)
      else if (at("deliverRetry")) Set(dispatch::message("commit", retryTok, "failed"))
      else Set(cancel)).oneOf()
    all {
      Set("assign", "assignRetry", "deliverFinish", "staleCommit", "deliverRetry",
        "cancel", "checkCancel").exists(at),
      dispatch::deliverAt(j, m), advance
    }
  }
  action Start = {
    nondet j = Set(1).oneOf()
    all { at("start") or at("startRetry"), dispatch::startAt(j), advance }
  }
  action ReplayCommit = {
    nondet j = Set(1).oneOf()
    nondet outcome = Set("failed").oneOf()
    all { at("commit") or at("commitRetry"), dispatch::commitAt(j, outcome), advance }
  }
  action ReplayResourceRetry = {
    nondet j = Set(1).oneOf()
    nondet m = Set(failed).oneOf()
    nondet keep = Set(true).oneOf()
    all { at("resourceRetry"), dispatch::resourceRetryAt(j, m, keep), advance }
  }
  action ReplayDuplicate = {
    nondet j = Set(1).oneOf()
    nondet m = Set(failed).oneOf()
    all { at("duplicate"), dispatch::duplicateAt(j, m), advance }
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
    ReplayEnqueue, ReplayClaim, ReplayDeliver, Start, ReplayCommit, ReplayResourceRetry, ReplayDuplicate,
    Finish, Tick, ReplayCancel, ReplaySupersede, ReplayReap, Idle
  }
}
