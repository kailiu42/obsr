// Replay a two-RPM job and a distinct job with attempt-scoped detached outputs.
module sign_mbt {
  import publish_core.* from "./publish"
  import publish_bounds.SIM from "./publish"
  var state: SignState
  var faults: Faults

  action replayInit = all { state' = signInit, faults' = clean }

  // A claim includes resolving the project key. Reopening the shared volume
  // requires the last executor holding a handle to have dropped its task.
  // In-place RPM writeback and isolated output writeback have distinct
  // fencing rules. The driver abstracts backoff by making the next claim due.
  def runnable(e: Event): bool = all {
    allowed(faults, e.kind, SIM),
    canSign(state, rpc(e), SIM),
    e.kind != "Claim" or state.signers != Set(),
    e.kind != "SignRecover" or ids.forall(i => state.executors.get(i).job == 0),
    {
      val worker = state.executors.get(e.i)
      if (worker.job == 0 or not(Set("Prepare", "WriteBack").contains(e.kind))) true
      else {
        val row = state.jobs.get(worker.job)
        hasCompanions(worker.job) or
          ((e.kind != "Prepare" or row.status != "done") and
           (row.attempt == worker.attempt or row.signed == Set()))
      }
    },
  }

  // Mix unconstrained choices with progress steps so faults do not dominate
  // signing through to import or settling claims that no longer need signing.
  val choices = signEvents.filter(runnable)
  val forward = choices.filter(e => Set("Claim", "Prepare", "SignParams",
    "SignDigest", "WriteBack", "Complete", "Obsolete", "Import").contains(e.kind))
  action ReplayEvent = {
    nondet progress = Bool.oneOf()
    nondet e = (if (progress and forward != Set()) forward else choices).oneOf()
    all {
      state' = signNext(state, rpc(e), SIM),
      faults' = spend(faults, e.kind),
    }
  }
  action Idle = all { choices == Set(), state' = state, faults' = faults }
  action replayStep = any { ReplayEvent, Idle }
}
