module dispatch_mbt {
  import dispatch_bounds.TLC from "./dispatch"
  // Use the production attempt and resource retry ceilings and one runnable key, so a Ready slot
  // selects exactly the revision requested by the trace.
  pure val MBT = TLC.with("attempts", 5).with("resourceRetries", 3)
  import dispatch(BOUNDS = MBT, BUGS = Set()).* from "./dispatch"

  action replayInit = init
  action ReplayEnqueue = {
    nondet j = JOBS.filter(mayEnqueue).oneOf()
    nondet sign = (if (job(j).replaces == 0) Bool else Set(row(j).sign)).oneOf()
    enqueueAt(j, state.epoch, sign)
  }
  action ReplayClaim = {
    nondet j = JOBS.oneOf()
    nondet w = WORKERS.filter(w => mayClaim(j, worker(w).route, w)).oneOf()
    claimAt(j, worker(w).route, w)
  }
  action ReplayCommit = {
    nondet j = JOBS.oneOf()
    nondet outcome = OUTCOMES.filter(o => mayCommit(j, o)).oneOf()
    commitAt(j, outcome)
  }
  action ReplayCancel = {
    nondet j = JOBS.oneOf()
    nondet mode = CANCEL_MODES.filter(m => mayCancel(j, state.epoch, m)).oneOf()
    requestCancelAt(j, state.epoch, mode)
  }
  action ReplaySupersede = {
    nondet old = JOBS.oneOf()
    nondet replacement = JOBS.filter(j => maySupersede(old, j)).oneOf()
    nondet sign = Bool.oneOf()
    supersedeAt(old, replacement, state.epoch, sign)
  }
  action ReplayConnect = {
    nondet w = WORKERS.filter(w => not(worker(w).online)).oneOf()
    nondet d = DISPATCHERS.oneOf()
    nondet explicit = Bool.oneOf()
    connectWithAt(w, d, explicit)
  }
  action ReplayReap = {
    nondet j = JOBS.filter(j => reapReady(job(j), state.redis)).oneOf()
    reapAt(j, state.epoch)
  }
  action ReplayGiveUp = {
    nondet j = JOBS.oneOf()
    giveUpAt(j, state.epoch)
  }

  // A live JobFinished frame reaches the session that issued its assignment,
  // not a new stream. Delayed unary CommitResult can be replayed on any channel.
  def deliverable(j: int, m: Message): bool =
    m.kind != "finish" or not(lockLive(row(j), m.token)) or owned(j)
  action ReplayDeliver = {
    nondet j = JOBS.oneOf()
    nondet m = job(j).messages.filter(m => deliverable(j, m)).oneOf()
    deliverAt(j, m)
  }
  action ReplayDuplicate = {
    nondet j = JOBS.oneOf()
    nondet m = job(j).messages.filter(m => deliverable(j, m)).oneOf()
    duplicateAt(j, m)
  }
  // Replay supplies an eligible retry destination: the reporting worker is
  // not drained and belongs to the online snapshot, or is the outage fallback.
  action ReplayResourceRetry = {
    nondet j = JOBS.oneOf()
    nondet m = job(j).messages.filter(m => mayResourceRetry(job(j), m)
      and not(worker(m.token.worker).draining)
      and (not(state.redis) or job(j).heartbeat > 0)).oneOf()
    nondet keep = Bool.oneOf()
    resourceRetryAt(j, m, keep)
  }

  action replayStep = any {
    ReplayEnqueue, ReplayClaim, Start, Heartbeat, Renew, ReplayCommit, Finish,
    ReplayCancel, ReplaySupersede, Drain, ReplayDeliver, ReplayResourceRetry, DropMessage, ReplayDuplicate,
    ReplayReap, ReplayGiveUp, SignSettle, Import, ImportFail, WorkerCrash,
    SessionDrop, ReplayConnect, Reconnect, ClearBadhost, LeaderFailover, RedisLoss, RedisRecover,
    Tick, Idle
  }
}
