// The halves spend separate budgets. Erasing a fault from the other half
// only frees capacity. EnvImport may arrive in either order, or never.
module sign_component {
  import publish_core.* from "./publish"
  import publish_bounds.TLC from "./publish"
  import signing_view.* from "./view"
  const MAX_DEFERS: int
  const LIVE_VIEW: bool
  var s: SignState
  var f: Faults
  pure def represent(state: SignState): SignState =
    if (LIVE_VIEW) liveView(state) else state
  action init = all { s' = represent(signInit), f' = clean }
  action move(e: Event): bool = all {
    if (e.kind == "Defer") f.defers < MAX_DEFERS else true,
    allowed(f, e.kind, TLC), canSign(s, rpc(e), TLC),
    s' = represent(signNext(s, rpc(e), TLC)), f' = spend(f, e.kind),
  }
  action step = any {
    { nondet e = signEvents.oneOf() move(e) },
    all { s' = s, f' = f },
  }
  invariant safety = safeSign(s) and viewPreserved(s, liveView(s))
  observation deferredSigned = ids.exists(j => {
    val row = s.jobs.get(j)
    row.deferrals > 0 and row.task == "succeeded"
  })
  observation deferredExhausted = ids.exists(j => {
    val row = s.jobs.get(j)
    row.deferrals > 0 and row.exhausted
  })
  // Permanent errors and disturbances (including Defer) are not fair actions.
  pure val progress = signEvents.filter(e => not(crashes.contains(e.kind)) and
    not(disruptions.contains(e.kind)) and
      not(Set("BackendUp", "Renew", "CompleteFail").contains(e.kind)))
  temporal fair = progress.forall(e => weakFair(move(e), (s, f)))
  temporal liveness = (fair and eventually(always(signerOk(s)))) implies eventually(always(terminal(s)))
}

module publish_sign_tlc {
  import publish_bounds.TLC from "./publish"
  import sign_component(MAX_DEFERS = TLC.budget, LIVE_VIEW = false).*
}

module publish_sign_live {
  import publish_bounds.TLC from "./publish"
  import sign_component(MAX_DEFERS = TLC.budget, LIVE_VIEW = true).*
}

module publish_projection {
  import publish_core.* from "./publish"
  import publish_bounds.SIM from "./publish"
  var x: System
  var sf: Faults
  var pf: Faults
  var projects: bool
  action traceInit = all { x' = initial, sf' = clean, pf' = clean, projects' = true }
  // A concrete step must be either a stutter or a member of each component's
  // action relation. Compare the entire record, including timers and ghosts.
  action traceStep = {
    val publishers = pubEvents(x.pub)
    val events = signEvents.union(publishers.exclude(Set(env(1), env(2))))
    // At most 97 choices in a safe state including Idle, below Quint's
    // default retry threshold. Failed guards backtrack without taking a step.
    nondet e = events.union(Set(at("Idle", 1))).oneOf()
    all {
      if (e.kind == "Idle") not(events.exists(a => enabledEvent(x, a, SIM)))
      else enabledEvent(x, e, SIM),
      {
        val y = if (e.kind == "Idle") x else advance(x, e, SIM)
        val pe = if (imported(y.sign) > imported(x.sign)) env(e.j) else e
        val sm = signEvents.contains(e) and canSign(x.sign, rpc(e), SIM)
        val pm = publishers.contains(pe) and canPub(x.pub, pe, SIM)
        all {
          x' = y,
          sf' = if (sm) spend(sf, e.kind) else sf,
          pf' = if (pm) spend(pf, pe.kind) else pf,
          projects' = all {
            if (sm) allowed(sf, e.kind, SIM) and y.sign == signNext(x.sign, rpc(e), SIM)
            else y.sign == x.sign,
            if (pm) allowed(pf, pe.kind, SIM) and y.pub == pubNext(x.pub, pe, SIM)
            else y.pub == x.pub,
          },
        }
      },
    }
  }
  invariant safety = projects and safe(x)
}
