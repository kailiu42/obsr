// Replay the signing component with the simulation's two-RPM first job.
module sign_mbt {
  import publish_core.* from "./publish"
  import publish_bounds.SIM from "./publish"
  var state: SignState
  var faults: Faults

  action replayInit = all { state' = signInit, faults' = clean }

  // A claim includes resolving the project key. Reopening the shared volume
  // requires the last executor holding a handle to have dropped its task.
  // Import unlinks the sealed tree, and a newer verified write fences older
  // writers. A stale executor can still attempt settlement (including Defer),
  // renewal or crash. The driver abstracts backoff by making the next claim due.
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
        (e.kind != "Prepare" or row.status != "done") and
          (row.attempt == worker.attempt or row.signed == Set())
      }
    },
  }

  // Mix unconstrained choices with progress steps so faults do not dominate
  // the two complete RPC/writeback sequences needed for a successful import.
  val choices = signEvents.filter(runnable)
  val forward = choices.filter(e => Set("Claim", "Prepare", "SignParams",
    "SignDigest", "WriteBack", "Complete", "Import").contains(e.kind))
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
