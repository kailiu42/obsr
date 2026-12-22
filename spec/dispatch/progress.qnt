module dispatch_progress {
  import progress_relation.* from "./progress_relation"

  var p: Progress
  action init = p' = initial

  action step = {
    nondet successor = successors(p).oneOf()
    p' = successor
  }

  // Fair actions choose from the same successor sets, with stronger guards
  // where required for concrete enablement.
  action Tick = {
    nondet successor = tick(p).oneOf()
    p' = successor
  }
  action ClaimClear = {
    nondet successor = claim(p).oneOf()
    all { claimWitness, p.penalty == 0, p' = successor }
  }
  action Submit = {
    nondet successor = submit(p).oneOf()
    p' = successor
  }
  action DeliverResult = {
    nondet successor = result(p).oneOf()
    all { p.pending, p' = successor }
  }
  action Reap = {
    nondet successor = reap(p).oneOf()
    p' = successor
  }
  action GiveUp = {
    nondet successor = giveUp(p).oneOf()
    p' = successor
  }
  action SignSettle = {
    nondet successor = signSettle(p).oneOf()
    p' = successor
  }
  action EnqueueReserved = {
    nondet successor = enqueueReserved(p).oneOf()
    p' = successor
  }

  temporal fair = all {
    weakFair(Tick, p), weakFair(ClaimClear, p), weakFair(Submit, p),
    weakFair(DeliverResult, p), weakFair(Reap, p), weakFair(GiveUp, p),
    weakFair(SignSettle, p), weakFair(EnqueueReserved, p)
  }
  temporal dL1 = (fair and eventually(always(p.capacity))) implies
    always((runnable(p) or p.phase == "signing") implies
      eventually(Set("finished", "done", "failed", "cancelled").contains(p.phase)))
  temporal dL2 = always((not(p.redis) and expired(p)) implies reapReady(p)) and
    (fair implies always((p.phase == "building" and p.cancel) implies
      eventually(p.phase != "building")))
  temporal dL3 = fair implies always(expired(p) implies eventually(not(active(p))))
  temporal s1 = fair implies always(p.reserved implies eventually(not(p.reserved)))
  // A resource retry leads to a result or cancellation unless a later attempt
  // is lost through a requeue that already existed (release, badhost or reap).
  temporal dL5 = (fair and eventually(always(p.capacity))) implies
    always(p.healed implies eventually(
      Set("signing", "finished", "done", "cancelled").contains(p.phase)
        or (scheduled(p) and not(p.healed))))
  temporal liveness = all { dL1, dL2, dL3, s1, dL5 }
}
