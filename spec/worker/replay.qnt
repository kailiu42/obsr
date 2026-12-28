module worker_replay_paths {
  import lifecycle.* from "./lifecycle"
  pure val opening = List(act("Welcome"), act("Ready"))
  pure val close = List(act("Check"), act("Eof"))
  pure val busyDrain = opening.concat(List(at("Assign", 1), act("HostDrain")))
  pure val report = List(at("Finish", 1), at("Queue", 1), at("Receipt", 1)).concat(close)
  pure val idlePath = opening.append(act("AdminDrain")).concat(close)
  pure val busyPath = busyDrain.concat(report)
  pure val resumePath = busyDrain.concat(List(act("Disconnect"), act("Retry"), act("Welcome"),
    grant("Resume", 1, 2))).concat(report)
}

module worker_replay_driver {
  import lifecycle.* from "./lifecycle"
  const PATHS: Set[List[Event]]
  // The oracle is the lifecycle relation; the trace is only a projection.
  var model: State
  var path: List[Event]
  var index: int
  var event: str
  var mode: str
  var runs: int
  var ready: int
  var exitCode: int

  action project(s: State, label: str): bool = all {
    model' = s, event' = label, mode' = s.mode,
    runs' = occupied(s), ready' = s.ready,
    exitCode' = terminationCode(s),
  }
  action init = {
    nondet schedule = PATHS.oneOf()
    all { path' = schedule, index' = 0, project(initial(2, false), "Init") }
  }
  action step = {
    val e = path.nth(index)
    all {
      index < path.length(), can(model, e),
      path' = path, index' = index + 1,
      project(advance(model, e, "none"), if (e.kind == "Eof") "Close" else e.kind),
    }
  }
}

module worker_replay_idle {
  import worker_replay_paths.idlePath
  import worker_replay_driver(PATHS = Set(idlePath)).*
}
module worker_replay_busy {
  import worker_replay_paths.busyPath
  import worker_replay_driver(PATHS = Set(busyPath)).*
}
module worker_replay_resume {
  import worker_replay_paths.resumePath
  import worker_replay_driver(PATHS = Set(resumePath)).*
}
module worker_replay_random {
  import worker_replay_paths.*
  import worker_replay_driver(PATHS = Set(idlePath, busyPath, resumePath)).*
}
