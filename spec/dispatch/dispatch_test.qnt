module dispatch_test {
  import dispatch_bounds.SIM from "./dispatch"
  pure val WitnessBounds = SIM.with("trackEdges", true)
  import dispatch(BOUNDS = WitnessBounds, BUGS = Set()).* from "./dispatch"
  import dispatch_schema.* from "./dispatch"
  import dispatch_test_claim_no_attempt_cap as G1
  import dispatch_test_cancel_mode_overwrite as G2
  import dispatch_test_badhost_in_memory as G3
  import dispatch_test_renew_drops_cancel as G4
  import dispatch_test_reap_no_epoch as G5
  import dispatch_test_commit_no_lease as Lease
  import dispatch_test_handover as Handover
  import dispatch_test_resource_retry_cap as ResourceCap

  def onWire(kind: str, payload: str): Message = message(kind, token(row(1)), payload)
  action accept = deliverAt(1, onWire("assign", ""))
  action deliverCommit(outcome: str): bool = deliverAt(1, onWire("commit", outcome))
  action deliverFinish = deliverAt(1, onWire("finish", ""))
  def saw(fromState: str, toState: str): bool =
    state.ghost.lastEdge == (fromState, toState) and row(1).status == toState and dS5
  // This model settles ordinary signing only. The PostgreSQL transition test
  // exercises signing -> scheduled with a bound pesign handoff and rejects it
  // without one. Keep the shared export inclusive of both paths.
  observation allModeledEdgesCovered =
    state.ghost.edgesSeen == TRANSITIONS.exclude(Set(("signing", "scheduled")))
  action resetForEdgeScenario = state' = initialState.with("ghost",
    initialState.ghost.with("edgesSeen", state.ghost.edgesSeen))

  run dS1WitnessTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(accept).then(startAt(1))
    .then(commitAt(1, "succeeded"))
    .then(sessionDropAt(1)).then(connectAt(1, 2)).then(resumeAt(1))
    .expect(oldAndCurrentTokens and row(1).attempt == 1 and row(1).lastLease == 2 and dS1)
    .then(deliverAt(1, message("commit", { attempt: 1, lease: 1, worker: 1 }, "succeeded")))
    .expect(row(1).status == "building" and row(1).committed == "" and dS1 and dS2)
    .then(commitAt(1, "succeeded")).then(deliverCommit("succeeded"))
    .expect(row(1).status == "finished" and row(1).lastLease == 2 and dS2)

  run dS2WitnessTest = init.then(enqueueAt(1, 1, false)).then(claimAt(1, 1, 1))
    .then(accept).then(commitAt(1, "succeeded"))
    .then(Tick).then(Tick).expect(row(1).leaseTicks == 0)
    .then(deliverCommit("succeeded"))
    .expect(row(1).status == "dispatched" and row(1).committed == "" and dS2)
    .then(reapAt(1, 1)).then(claimAt(1, 2, 2)).then(accept)
    .then(commitAt(1, "succeeded")).then(duplicateAt(1, onWire("commit", "succeeded")))
    .expect(row(1).status == "finished" and row(1).committed == "succeeded" and dS2)
    .then(deliverCommit("succeeded"))
    .expect(row(1).status == "finished" and state.ghost.lastEdge == NO_EDGE and dS2)

  run dS3WitnessTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).expect(row(1).attempt == 1 and row(1).lastLease == 1 and dS3)
    .then(Tick).then(Tick).then(reapAt(1, 1))
    .then(claimAt(1, 2, 2)).expect(row(1).attempt == 2 and row(1).lastLease == 2 and dS3)
    .then(Tick).then(Tick).then(reapAt(1, 1)).expect(not(mayClaim(1, 1, 1)))
    .then(giveUpAt(1, 1))
    .expect(row(1).status == "failed" and row(1).attempt == 2 and dS3)

  run dS4WitnessTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(accept).then(startAt(1)).then(commitAt(1, "failed"))
    .then(supersedeAt(1, 2, 1, true))
    .expect(job(1).superseded and row(1).cancel == "discard"
      and row(2).status == "absent" and job(2).replaces == 1 and dS4)
    .expect(not(mayEnqueue(2)) and not(mayCancel(1, 1, "kill"))
      and not(mayCancel(1, 1, "badhost")))
    .then(deliverCommit("failed")).expect(row(1).status == "building" and dS4)
    .then(finishAt(1)).then(deliverFinish).then(enqueueAt(2, 1, true))
    .expect(row(1).status == "cancelled" and row(2).status == "scheduled" and dS4)
    .then(importAt(1).fail())

  run supersedeKeepsDeliveredCancelTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(requestCancelAt(1, 1, "discard"))
    .then(deliverAt(1, onWire("cancel", "discard"))).then(accept)
    .then(supersedeAt(1, 2, 1, false))
    .expect(job(1).superseded and row(1).cancel == "discard"
      and row(2).status == "absent" and job(2).replaces == 1
      and not(job(1).messages.contains(onWire("cancel", "discard"))))

  run staleFinishThenCancelTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(accept).then(finishAt(1))
    .then(Tick).then(Tick).then(deliverFinish)
    .expect(row(1).status == "dispatched" and row(1).leaseTicks == 0)
    .then(requestCancelAt(1, 1, "kill"))
    .expect(row(1).status == "dispatched" and row(1).cancel == "kill"
      and job(1).messages.contains(onWire("cancel", "kill")))

  // Deterministic branch witnesses collectively hit every modeled edge. Each
  // expect checks the actual edge from the protocol step, not just its target.
  run signingAndImport = enqueueAt(1, 1, true).expect(INITIAL.contains(row(1).status) and dS5)
    .then(claimAt(1, 1, 1)).expect(saw("scheduled", "dispatched"))
    .then(accept).then(startAt(1)).expect(saw("dispatched", "building"))
    .then(commitAt(1, "succeeded")).then(deliverCommit("succeeded"))
    .expect(saw("building", "signing"))
    .then(signSettleAt(1)).expect(saw("signing", "finished"))
    .then(importAt(1)).expect(saw("finished", "done"))

  run supersedeScheduled = enqueueAt(1, 1, false).then(supersedeAt(1, 2, 1, false))
    .expect(saw("scheduled", "cancelled") and row(2).status == "scheduled")

  run exhaustedRetries = enqueueAt(1, 1, false).then(claimAt(1, 1, 1))
    .then(Tick).then(Tick).then(reapAt(1, 1)).expect(saw("dispatched", "scheduled"))
    .then(claimAt(1, 2, 2)).then(accept).then(startAt(1))
    .then(finishAt(1)).then(deliverFinish).expect(saw("building", "scheduled"))
    .then(giveUpAt(1, 1)).expect(saw("scheduled", "failed"))

  run cancelSigning = enqueueAt(1, 1, true).then(claimAt(1, 1, 1)).then(accept)
    .then(commitAt(1, "succeeded")).then(deliverCommit("succeeded"))
    .expect(saw("dispatched", "signing"))
    .then(requestCancelAt(1, 1, "discard")).expect(saw("signing", "cancelled"))

  run cancelDispatched = enqueueAt(1, 1, false).then(claimAt(1, 1, 1)).then(accept)
    .then(requestCancelAt(1, 1, "discard")).then(finishAt(1)).then(deliverFinish)
    .expect(saw("dispatched", "cancelled"))

  run supersedeFinished = enqueueAt(1, 1, false).then(claimAt(1, 1, 1)).then(accept)
    .then(commitAt(1, "succeeded")).then(deliverCommit("succeeded"))
    .expect(saw("dispatched", "finished"))
    .then(supersedeAt(1, 2, 1, false))
    .expect(saw("finished", "cancelled") and row(2).status == "scheduled")

  run importFailure = enqueueAt(1, 1, false).then(claimAt(1, 1, 1)).then(accept)
    .then(startAt(1)).then(commitAt(1, "succeeded")).then(deliverCommit("succeeded"))
    .expect(saw("building", "finished"))
    .then(importFailAt(1)).expect(saw("finished", "failed"))

  run cancelBuilding = enqueueAt(1, 1, false).then(claimAt(1, 1, 1)).then(accept)
    .then(startAt(1)).then(requestCancelAt(1, 1, "kill"))
    .then(Tick).then(Tick).then(reapAt(1, 1))
    .expect(saw("building", "cancelled"))

  // No single production trace can cover all terminal branches with two jobs.
  // Run independent scenarios, carrying only their observed edges across resets.
  run dS5AndAllModeledEdgesCoveredWitnessTest = init.then(signingAndImport)
    .then(resetForEdgeScenario).then(supersedeScheduled)
    .then(resetForEdgeScenario).then(exhaustedRetries)
    .then(resetForEdgeScenario).then(cancelSigning)
    .then(resetForEdgeScenario).then(cancelDispatched)
    .then(resetForEdgeScenario).then(supersedeFinished)
    .then(resetForEdgeScenario).then(importFailure)
    .then(resetForEdgeScenario).then(cancelBuilding)
    .expect(allModeledEdgesCovered)

  run afterFailover = init.then(enqueueAt(1, 1, false)).then(claimAt(1, 1, 1))
    .then(LeaderFailover).then(Tick).then(Tick)

  run staleReaperRejectedTest = afterFailover.then(reapAt(1, 1).fail())

  run staleSupersedeRejectedTest = afterFailover
    .expect(maySupersede(1, 2))
    .then(supersedeAt(1, 2, 1, true).fail())

  run reservedAfterFailoverTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(supersedeAt(1, 2, 1, true))
    .then(LeaderFailover).then(drainAt(1)).then(drainAt(2)).then(drainAt(3))
    .expect(job(2).replaces == 1 and not(mayEnqueue(2)))
    .then(Tick).then(Tick).then(reapAt(1, 2))
    .expect(row(1).status == "cancelled" and mayEnqueue(2))
    .then(enqueueReserved(2))
    .expect(row(2).status == "scheduled" and row(2).sign and job(2).replaces == 0 and safety)

  run ordinaryArrivalNotFairTest = init.then(enqueueReserved(1).fail())

  run staleCancelRejectedTest = afterFailover.then(requestCancelAt(1, 1, "discard").fail())

  run staleGiveUpRejectedTest = afterFailover.then(reapAt(1, 2))
    .then(claimAt(1, 2, 2)).then(Tick).then(Tick).then(reapAt(1, 2))
    .then(giveUpAt(1, 1).fail())

  run staleSchedulerRejectedTest = afterFailover.then(reapAt(1, 2))
    .then(requestCancelAt(1, 2, "discard")).then(enqueueAt(2, 1, false).fail())

  run dS6WitnessTest = afterFailover
    .expect(not(mayCancel(1, 1, "discard")))
    .then(reapAt(1, 2)).expect(row(1).status == "scheduled" and state.epoch == 2 and dS6)
    .then(requestCancelAt(1, 2, "discard"))
    .then(enqueueAt(2, 2, false))
    .expect(row(2).status == "scheduled" and dS6)

  run dS7WitnessTest = init.then(enqueueAt(1, 1, false)).then(claimAt(1, 1, 1))
    .then(duplicateAt(1, onWire("assign", ""))).then(accept)
    .expect(job(1).accepted and occupied(1) == 1 and dS7)
    .then(enqueueAt(3, 1, false)).expect(not(mayClaim(3, 1, 1)))
    .then(drainAt(1)).then(startAt(1)).then(finishAt(1)).then(deliverFinish)
    .expect(not(job(1).accepted) and occupied(1) == 0 and dS7)
    .expect(not(mayClaim(1, 1, 1))).then(claimAt(1, 2, 2)).then(accept)
    .expect(job(1).accepted and row(1).worker == 2 and dS7)

  run dS8WitnessTest = init.then(enqueueAt(1, 1, false)).then(claimAt(1, 1, 1))
    .then(accept).then(commitAt(1, "badhost")).then(deliverCommit("badhost"))
    .expect(row(1).status == "scheduled" and row(1).badhosts.get(1).ticks == 2 and dS8)
    .expect(not(mayClaim(1, 1, 1)))
    .then(sessionDropAt(1)).then(connectAt(1, 2)).expect(not(mayClaim(1, 2, 1)))
    .then(Tick).then(Tick).then(claimAt(1, 2, 1))
    .expect(row(1).worker == 1 and row(1).attempt == 2 and dS8)

  run badhostClearIsWorkerSpecificTest = init.then(enqueueAt(1, 1, false)).then(claimAt(1, 1, 1))
    .then(accept).then(commitAt(1, "badhost")).then(deliverCommit("badhost"))
    .then(claimAt(1, 2, 2)).then(accept).then(commitAt(1, "badhost")).then(deliverCommit("badhost"))
    .then(clearBadhostAt(1)).expect(effectiveTicks(state, row(1), 1) == 0
      and effectiveTicks(state, row(1), 2) == BADHOST_TICKS and dS8)

  run badhostRestartNeedsExplicitIncarnationTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(accept).then(commitAt(1, "badhost")).then(deliverCommit("badhost"))
    .then(crashAt(1)).then(connectWithAt(1, 2, false)).expect(not(mayClaim(1, 2, 1)))
    .then(sessionDropAt(1)).then(connectAt(1, 2))
    .expect(not(mayClaimWith(1, 2, 1, 1)) and mayClaimWith(1, 2, 1, 0))
    .then(claimAt(1, 2, 1)).expect(dS8)

  run badhostClearDoesNotFenceLiveCommitTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(accept).then(commitAt(1, "badhost"))
    .then(clearBadhostAt(1)).expect(lockLive(row(1), token(row(1))))
    .then(deliverCommit("badhost"))
    .expect(row(1).committed == "badhost" and mayClaim(1, 1, 1) and dS2 and dS8)

  run dS9WitnessTest = init.then(enqueueAt(1, 1, false)).then(claimAt(1, 1, 1))
    .then(accept).then(startAt(1)).then(Tick)
    .then(requestCancelAt(1, 1, "kill")).then(dropAt(1, onWire("cancel", "kill")))
    .expect(job(1).informed == "" and row(1).leaseTicks == 1)
    .then(renewAt(1))
    .expect(job(1).messages.contains(onWire("renew", "kill")) and row(1).leaseTicks == 1 and dS9)
    .then(deliverAt(1, onWire("renew", "kill"))).expect(job(1).informed == "kill")
    .expect(not(mayCommit(1, "succeeded")))
    .then(commitAt(1, "failed")).then(deliverCommit("failed"))
    .expect(row(1).status == "finished" and row(1).committed == "failed" and dS9)

  run redisFallbackWitnessTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(accept).then(startAt(1))
    .then(Tick).then(heartbeatAt(1)).then(requestCancelAt(1, 1, "discard"))
    .expect(not(reapReady(job(1), state.redis))).then(Tick)
    .expect(row(1).leaseTicks == 0 and job(1).heartbeat > 0 and not(reapReady(job(1), state.redis)))
    .then(RedisLoss)
    .expect(not(state.redis) and reapWithoutRedis)
    .then(reapAt(1, 1)).expect(not(state.redis) and row(1).status == "cancelled")

  run failedOnce = init.then(enqueueAt(1, 1, false)).then(claimAt(1, 1, 1))
    .then(accept).then(startAt(1)).then(commitAt(1, "failed"))

  // The replay is read-only and the same worker is immediately eligible.
  run dS10WitnessTest = failedOnce.then(resourceRetryAt(1, onWire("commit", "failed"), true))
    .expect(saw("building", "scheduled") and row(1).resourceRetries == 1 and dS10)
    .expect(mayClaim(1, 1, 1) and not(mayResourceRetry(job(1), onWire("commit", "failed"))))
    .then(deliverCommit("failed")).expect(row(1).status == "scheduled" and row(1).resourceRetries == 1)
    .then(claimAt(1, 1, 1)).then(accept).then(commitAt(1, "failed"))
    .expect(not(mayResourceRetry(job(1), onWire("commit", "failed"))))
    .then(deliverCommit("failed")).expect(row(1).status == "finished" and safety)

  run resourceRetryCancelTest = failedOnce.then(requestCancelAt(1, 1, "kill"))
    .then(resourceRetryAt(1, onWire("commit", "failed"), false).fail())

  run resourceRetrySupersedeTest = failedOnce.then(supersedeAt(1, 2, 1, false))
    .then(resourceRetryAt(1, onWire("commit", "failed"), false).fail())

  run resourceRetryThenSupersedeTest = failedOnce
    .then(resourceRetryAt(1, onWire("commit", "failed"), false))
    .then(supersedeAt(1, 2, 1, false))
    .expect(row(1).status == "cancelled" and row(2).status == "scheduled" and safety)

  run resourceRetryExpiredTest = failedOnce.then(Tick).then(Tick)
    .then(resourceRetryAt(1, onWire("commit", "failed"), false).fail())

  run resourceRetryAttemptCapTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(Tick).then(Tick).then(reapAt(1, 1))
    .then(claimAt(1, 1, 1)).then(accept).then(commitAt(1, "failed"))
    .expect(row(1).attempt == MAX_ATTEMPTS and row(1).resourceRetries < RESOURCE_RETRIES)
    .expect(not(mayResourceRetry(job(1), onWire("commit", "failed"))))
    .then(deliverCommit("failed"))
    .expect(row(1).status == "finished" and row(1).resourceRetries == 0 and safety)

  run resourceRetryStaleTest = failedOnce.then(resourceRetryAt(1, onWire("commit", "failed"), true))
    .then(claimAt(1, 2, 2))
    .expect(not(mayResourceRetry(job(1), message("commit", { attempt: 1, lease: 1, worker: 1 }, "failed"))))
    .then(deliverAt(1, message("commit", { attempt: 1, lease: 1, worker: 1 }, "failed")))
    .expect(row(1).status == "dispatched" and row(1).attempt == 2 and safety)

  // All workers can be deliberately taken out of service with no faults.
  // The fair stuttering continuation lacks D-L1's capacity premise.
  run allDrainedCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(drainAt(1)).then(drainAt(2)).then(drainAt(3))
    .expect(row(1).status == "scheduled" and row(1).cancel == "" and safety
      and WORKERS.forall(w => not(available(w)) and not(mayClaim(1, worker(w).route, w))))
    .then(Idle).then(giveUpAt(1, 1).fail())

  run remainingCapacityTest = init.then(enqueueAt(1, 1, false))
    .then(drainAt(1)).then(drainAt(3))
    .expect(available(2) and mayClaim(1, worker(2).route, 2))
    .then(claimAt(1, 2, 2)).then(accept)
    .then(commitAt(1, "succeeded")).then(deliverCommit("succeeded"))
    .expect(row(1).status == "finished" and safety)
}

module dispatch_test_resource_retry_cap {
  import dispatch_bounds.HEAL from "./dispatch"
  import dispatch(BOUNDS = HEAL, BUGS = Set()).* from "./dispatch"

  def frame(kind: str, payload: str): Message = message(kind, token(row(1)), payload)
  action claimAndFail = claimAt(1, 1, 1).then(deliverAt(1, frame("assign", "")))
    .then(commitAt(1, "failed"))

  run resourceRetryBudgetTest = init.then(enqueueAt(1, 1, false)).then(claimAndFail)
    .then(resourceRetryAt(1, frame("commit", "failed"), false))
    .then(claimAndFail)
    .expect(row(1).resourceRetries == RESOURCE_RETRIES and row(1).attempt < MAX_ATTEMPTS)
    .expect(not(mayResourceRetry(job(1), frame("commit", "failed"))))
    .then(deliverAt(1, frame("commit", "failed")))
    .expect(row(1).status == "finished" and row(1).resourceRetries == RESOURCE_RETRIES and safety)
}

module dispatch_test_claim_no_attempt_cap {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch(BOUNDS = TLC, BUGS = Set("claim_no_attempt_cap")).* from "./dispatch"

  run claimNoAttemptCapCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(Tick).then(Tick).then(reapAt(1, 1))
    .then(claimAt(1, 1, 1)).then(Tick).then(Tick).then(reapAt(1, 1))
    .then(claimAt(1, 1, 1)).expect(row(1).attempt == 3 and not(dS3))
}

module dispatch_test_cancel_mode_overwrite {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch(BOUNDS = TLC, BUGS = Set("cancel_mode_overwrite")).* from "./dispatch"

  run cancelModeOverwriteCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(deliverAt(1, message("assign", token(row(1)), "")))
    .then(startAt(1)).then(commitAt(1, "failed"))
    .then(supersedeAt(1, 2, 1, false)).then(requestCancelAt(1, 1, "kill"))
    .then(deliverAt(1, message("commit", token(row(1)), "failed"))).then(importAt(1))
    .expect(job(1).superseded and row(1).status == "done" and not(dS4))
}

module dispatch_test_badhost_in_memory {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch(BOUNDS = TLC, BUGS = Set("badhost_in_memory")).* from "./dispatch"

  run badhostInMemoryCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(deliverAt(1, message("assign", token(row(1)), "")))
    .then(commitAt(1, "badhost")).then(deliverAt(1, message("commit", token(row(1)), "badhost")))
    .expect(not(mayClaim(1, 1, 1))).then(sessionDropAt(1)).then(connectAt(1, 2))
    .then(claimAt(1, 2, 1))
    .expect(row(1).worker == 1 and row(1).badhosts.get(1).ticks > 0 and not(dS8))
}

module dispatch_test_renew_drops_cancel {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch(BOUNDS = TLC, BUGS = Set("renew_drops_cancel")).* from "./dispatch"

  run renewDropsCancelCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(deliverAt(1, message("assign", token(row(1)), "")))
    .then(startAt(1)).then(requestCancelAt(1, 1, "kill"))
    .then(dropAt(1, message("cancel", token(row(1)), "kill"))).then(renewAt(1))
    .expect(job(1).messages.contains(message("renew", token(row(1)), "")) and not(dS9))
}

module dispatch_test_reap_no_epoch {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch(BOUNDS = TLC, BUGS = Set("reap_no_epoch")).* from "./dispatch"

  run reapNoEpochCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(LeaderFailover).then(Tick).then(Tick)
    .then(reapAt(1, 1)).expect(row(1).status == "scheduled" and state.epoch == 2
      and not(dS6) and dS1 and dS2 and dS3 and dS4)
}

module dispatch_test_commit_no_lease {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch(BOUNDS = TLC, BUGS = Set("commit_no_lease")).* from "./dispatch"

  run commitNoLeaseCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(deliverAt(1, message("assign", token(row(1)), "")))
    .then(commitAt(1, "succeeded")).then(Tick).then(Tick).expect(row(1).leaseTicks == 0)
    .then(deliverAt(1, message("commit", token(row(1)), "succeeded")))
    .expect(row(1).status == "finished" and row(1).committed == "succeeded" and not(dS2))
}

module dispatch_test_handover {
  import dispatch_bounds.TLC from "./dispatch"
  import dispatch(BOUNDS = TLC, BUGS = Set("handover_reuses_lease")).* from "./dispatch"

  run handoverReusesLeaseCounterexampleTest = init.then(enqueueAt(1, 1, false))
    .then(claimAt(1, 1, 1)).then(deliverAt(1, message("assign", token(row(1)), "")))
    .then(commitAt(1, "succeeded"))
    .then(sessionDropAt(1)).then(connectAt(1, 2)).then(resumeAt(1))
    .expect(not(dS1))
    .then(deliverAt(1, message("commit", {attempt: 1, lease: 1, worker: 1}, "succeeded")))
    .expect(row(1).status == "finished")
}
