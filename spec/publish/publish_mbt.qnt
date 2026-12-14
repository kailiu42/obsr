module publish_mbt {
  import publish_core.* from "./publish"
  import publish_bounds.SIM from "./publish"

  var p: PubState
  var faults: Faults
  // The implementation starts grace on first observation, which can be
  // later than Stage/Seal. Schedule only collections for which a Tick has
  // elapsed since observing a superseded, unreferenced directory.
  var aged: Set[int]

  action replayInit = all { p' = pubInit, faults' = clean, aged' = Set() }
  val choices = pubEvents(p).filter(e =>
    allowed(faults, e.kind, SIM) and canPub(p, e, SIM) and
      (e.kind != "GC" or aged.contains(e.j)))
  // Bias some steps toward reaching Seal/Switch before spending all faults.
  // PolicyChange is a real write without an import or withdrawal.
  val forward = choices.filter(e =>
    not(crashes.contains(e.kind)) and not(disruptions.contains(e.kind)))
  action ReplayEvent = {
    nondet progress = Bool.oneOf()
    nondet e = (if (progress and forward != Set()) forward else choices).oneOf()
    all {
      p' = pubNext(p, e, SIM),
      faults' = spend(faults, e.kind),
      aged' = if (e.kind == "Tick")
        p.snapshots.keys().filter(g => g < p.generation and g != p.pg and g != p.current)
      else if (e.kind == "Seal") aged.exclude(Set(p.actors.get(e.i).generation))
      else aged,
    }
  }
  action Idle = all { choices.size() == 0, p' = p, faults' = faults, aged' = aged }
  action replayStep = any { ReplayEvent, Idle }
}
