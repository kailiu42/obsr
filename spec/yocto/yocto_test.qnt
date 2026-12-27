module yocto_test {
  import yocto_test_paths as Good
  import yocto_test_batch_limit as Limit
  import yocto_test_modes.*
  import yocto_test_m3.*
  import yocto_test_mutants.*

  run yS1WorkerAttemptTest = Good::workerAttempt
  run yS1CurrentWorkerTest = Good::currentWorker
  run yS1StaleImportTest = Good::staleImport
  run yS1PlannerAttemptTest = Good::plannerAttempt
  run yS1CurrentPlannerTest = Good::currentPlanner
  run yS1PlannerTaskTokenTest = Good::plannerTaskToken
  run yS1LeaderEpochTest = Good::leaderEpoch
  run yS1CurrentEpochTest = Good::currentEpoch
  run yS2OutOfOrderPlanTest = Good::outOfOrder
  run yS2RejectOldResultTest = Good::rejectOld
  run yS2AdoptOldResultTest = Good::adoptOld
  run yS2RejectSupersededJobReplayTest = Good::rejectSupersededJobReplay
  run yS3ActualSignatureTest = Good::actualSignature
  run yS3ConfirmSignatureTest = Good::confirmSignature
  run yS4DuplicateTest = Good::duplicate
  run yS5AtomicBatchTest = Good::atomicBatch
  run yS5PreciseMembershipTest = Good::preciseMembership
  run yS5InvalidImportTest = Good::invalidImport
  run yS6FinishedBatchTest = Good::finishedBatch
  run yS6SigningBatchTest = Good::signingBatch
  run yS6MixedModesTest = Good::mixedModes
  run yS7RunningPlanTest = Good::finishPendingPlan
  run yS7DependencyRecoveryTest = Good::finishRecovery
  run yS7LostJobTest = Good::finishLostJob
  run yS7BrokenContextTest = Good::brokenContext
  run yS8DoneIsTerminalTest = Good::doneIsTerminal
  run yS9FailureHeldTest = Good::failureHeld
  run yS9RetryTest = Good::retryFailed
  run typedRetryDoesNotSettleTest = Good::typedRetryDoesNotSettle
  run nonconvergingBatchStopsTest = Limit::nonconvergingBatchStops
  run unihashCutTest = Good::unihashCut
}

module yocto_test_batch_limit {
  import yocto_bounds.SIM from "./yocto"
  pure val LIMITED = SIM.with("maxRounds", 1).with("modes", Set("batch"))
  import yocto_model(C = LIMITED, BUG = "none") as M from "./yocto"

  action plan = M::StartPlanAt.then(M::CommitPlanAt(M::s.planner.attempt))
    .then(M::IngestPlanAt(M::s.epoch))
  action nonconvergingBatchStops = M::InitAt(Set(), Set(1), 0).then(M::NewCommitAt)
    .then(plan).then(M::EnqueueBatchAt).then(M::ClaimAt(1))
    .then(M::BuildUnitAt(1, 1)).then(M::BuildUnitAt(1, 2)).then(M::BuildUnitAt(1, 3))
    .then(M::UnihashChangeAt(1)).then(M::CommitAt(1, 1)).then(M::ImportAt(1, 1))
    .then(plan)
    .expect(M::s.batchRounds.get(2) == 1 and M::quiet and M::classify(2) == "failed" and M::safety)
    .then(M::EnqueueBatchAt.fail())
}

module yocto_test_paths {
  import yocto_bounds.SIM from "./yocto"
  import yocto_core.Job from "./yocto"
  import yocto_core.Result from "./yocto"
  import yocto_core.State from "./yocto"
  import yocto_model(C = SIM, BUG = "none") as M from "./yocto"

  pure val units = Set(1, 2, 3)
  def result(p: int): Result = M::s.results.get(p)
  def job(id: int): Job = M::s.jobs.get(id)
  def status(p: int): str = M::classify(p)
  def activeSignature(p: int): int = M::s.plan.expected.get(p)

  action plan = M::StartPlanAt.then(M::CommitPlanAt(M::s.planner.attempt))
    .then(M::IngestPlanAt(M::s.epoch))
  action fresh = M::InitAt(Set(), Set(), 0).then(plan)
  action claimRoot(id: int): bool = M::ClaimAt(id).then(M::BuildUnitAt(id, 1))
  action finishUnit(id: int, p: int): bool = M::ClaimAt(id).then(M::BuildUnitAt(id, p))
    .then(M::CommitAt(id, 1)).then(M::ImportAt(id, 1))
  action buildAll(id: int): bool = claimRoot(id)
    .then(M::BuildUnitAt(id, 2)).then(M::BuildUnitAt(id, 3))
  action completeBatch(id: int): bool = buildAll(id).then(M::CommitAt(id, 1))
  action buildBatch(id: int): bool = M::EnqueueBatchAt.then(completeBatch(id)).then(M::ImportAt(id, 1))
  action rootWave(id: int): bool = M::EnqueueWaveAt.then(finishUnit(id, 1)).then(plan)
  action leafWave(first: int): bool = M::EnqueueWaveAt
    .expect(job(first).units == Set(2) and job(first + 1).units == Set(3) and M::yS6)
    .then(finishUnit(first, 2)).then(finishUnit(first + 1, 3))
  action oneFinished = fresh.then(M::EnqueueWaveAt)
    .then(claimRoot(1)).then(M::CommitAt(1, 1))
  action oneImported = oneFinished.then(M::ImportAt(1, 1))

  // Y-S1: the stale tokens were once valid, and the corresponding current
  // worker/planner/leader still has a write it can make after the fence.
  action workerReassigned = fresh.then(M::EnqueueWaveAt).then(claimRoot(1))
    .then(M::WorkerCrashAt(1)).then(M::ReapAt(1)).then(claimRoot(1))
    .expect(job(1).attempt == 2 and job(1).status == "building" and result(1).job == 0)
  action workerAttempt = workerReassigned.then(M::CommitAt(1, 1).fail())
  action typedRetryDoesNotSettle = fresh.then(M::EnqueueBatchAt).then(claimRoot(1))
    .then(M::BadHostAt(1, 1))
    .expect(job(1).status == "scheduled" and M::s.settleSeq == 0
      and M::s.batchRounds.get(1) == 1 and units.forall(p => result(p).job == 0))
    .then(claimRoot(1)).then(M::BadHostAt(1, 2))
    .expect(job(1).status == "scheduled" and M::s.settleSeq == 0)
    .then(M::SettleLostAt(1))
    .expect(M::s.settleSeq == 1 and M::s.lastSettled.status == "failed" and M::safety)
    .then(fresh).then(M::EnqueueBatchAt).then(claimRoot(1)).then(M::ResourceRetryAt(1, 1))
    .expect(job(1).status == "scheduled" and M::s.settleSeq == 0
      and M::s.batchRounds.get(1) == 1 and units.forall(p => result(p).job == 0)
      and M::safety)
  action currentCommit = workerReassigned.then(M::CommitAt(1, 2))
  action staleImport = currentCommit.then(M::ImportAt(1, 1).fail())
  action currentWorker = currentCommit.then(M::ImportAt(1, 2))
    .expect(result(1).attempt == 2 and M::safety)

  action plannerReassigned = M::InitAt(Set(), Set(), 0).then(M::StartPlanAt)
    .then(M::PlannerCrashAt).then(M::ReapPlanAt).then(M::StartPlanAt)
    .expect(M::s.planner.attempt == 2 and M::s.plan.generation == 0)
  action plannerAttempt = plannerReassigned.then(M::CommitPlanAt(1).fail())
  action currentPlanner = plannerReassigned.then(M::CommitPlanAt(2)).then(M::IngestPlanAt(1))
    .expect(M::s.plan.context == 1 and M::safety)

  action firstTask = M::InitAt(Set(), Set(), 0).then(M::StartPlanAt)
    .expect(M::s.planner.attempt == 1)
  action nextTask(oldId: int): bool = M::CommitPlanFor(oldId, 1).then(M::IngestPlanAt(1))
    .then(M::NewCommitAt).then(M::StartPlanAt)
    .expect(M::s.planner.id != oldId and M::s.planner.attempt == 1)
  action rejectPreviousTask(oldId: int): bool = nextTask(oldId).then(M::CommitPlanFor(oldId, 1).fail())
  // Replay the prefix after checking the disabled action, which has no next state.
  action plannerTaskToken = firstTask.then(rejectPreviousTask(M::s.planner.id))
    .then(firstTask).then(nextTask(M::s.planner.id))
    .then(M::CommitPlanFor(M::s.planner.id, 1)).then(M::IngestPlanAt(1))
    .expect(M::s.plan.context == 2 and M::safety)

  action leaderChanged = M::InitAt(Set(), Set(), 0).then(M::StartPlanAt)
    .then(M::CommitPlanAt(1)).then(M::LeaderFailoverAt)
    .expect(M::s.epoch == 2 and M::s.plan.generation == 0)
  action leaderEpoch = leaderChanged.then(M::IngestPlanAt(1).fail())
  action currentEpoch = leaderChanged.then(M::IngestPlanAt(2))
    .expect(M::s.plan.context == 1 and M::safety)

  // Y-S2: a fresh plan does not cancel work, but rechecks its results.
  action outOfOrder = fresh.then(M::NewCommitAt).then(plan)
    .expect(M::s.plan.generation == 2 and M::s.plan.context == 2)
    .then(M::ReplayPlanAt(1))
    .expect(M::s.plan.generation == 2 and M::s.plan.context == 2 and M::safety)

  action rejectOld = oneFinished.then(M::NewCommitAt).then(plan)
    .expect(job(1).context == 1 and M::s.plan.context == 2 and result(1).job == 0)
    .then(M::ImportAt(1, 1))
    .expect(result(1).job == 0 and M::s.lastSettled.id == 1 and M::obsRejectOld and M::safety)

  action adoptOld = M::InitAt(Set(), Set(1), 0).then(plan)
    .then(M::NewCommitAt).then(plan).then(M::EnqueueWaveAt).then(claimRoot(1))
    .then(M::UnihashChangeAt(1)).then(plan)
    .expect(job(1).generation == 2 and M::s.plan.generation == 3)
    .then(M::CommitAt(1, 1)).then(M::ImportAt(1, 1))
    .expect(result(1).job == 1 and result(1).actual == activeSignature(1)
      and status(1) == "succeeded" and M::obsAdoptOld and M::safety)

  action rejectSupersededJobReplay = oneImported.then(M::NewCommitAt).then(plan)
    .then(rootWave(2)).expect(result(1).job == 2 and status(1) == "succeeded" and M::safety)
    .then(M::ImportAt(1, 1).fail())

  // Y-S3: the actual signature can move while the planned signature is fixed.
  action actualSignature = M::InitAt(Set(), Set(1), 0).then(plan)
    .then(M::NewCommitAt).then(plan).then(M::EnqueueBatchAt).then(claimRoot(1))
    .then(M::UnihashChangeAt(1)).then(M::BuildUnitAt(1, 2)).then(M::BuildUnitAt(1, 3))
    .then(M::CommitAt(1, 1)).then(M::ImportAt(1, 1))
    .expect(result(2).outcome == "succeeded" and result(2).actual != activeSignature(2))
    .expect(status(2) != "succeeded" and result(2).lastSuccess == M::noSignature and M::yS3)
  action confirmSignature = actualSignature.then(plan).expect(status(2) == "succeeded"
    and result(2).lastSuccess == activeSignature(2) and M::safety)

  // Y-S4: compare durable results, disposition, and settlement sequence
  // across duplicate delivery before import and re-import after settlement.
  def sameSettlement(before: State): bool =
    M::s.results == before.results and M::s.lastSettled == before.lastSettled
      and M::s.settleSeq == before.settleSeq and M::safety
  action redeliver(before: State): bool = M::DuplicateCommitAt(1, 1).expect(sameSettlement(before))
    .then(M::ImportAt(1, 1)).expect(sameSettlement(before))
  action duplicate = oneFinished.then(M::DuplicateCommitAt(1, 1))
    .expect(job(1).status == "finished" and result(1).job == 0 and M::s.settleSeq == 0)
    .then(M::ImportAt(1, 1)).expect(M::s.settleSeq == 1 and result(1).job == 1 and M::yS4)
    .then(redeliver(M::s))

  // Y-S5: neither a subset of the batch nor an extra precise unit can be
  // published. A failed validation writes no package result before settlement.
  action atomicBatch = fresh.then(M::EnqueueBatchAt).then(completeBatch(1))
    .expect(job(1).status == "finished" and units.forall(p => result(p).job == 0))
    .then(M::ImportAt(1, 1))
    .expect(M::s.lastSettled.status == "done" and M::s.lastSettled.applied == units
        and units.forall(p => result(p).job == 1 and status(p) == "succeeded") and M::safety)

  action preciseMembership = oneImported.expect(M::s.lastSettled.applied == Set(1) and result(1).job == 1
      and result(2).job == 0 and result(3).job == 0 and M::safety)

  action invalidImport = oneFinished.then(M::ImportInvalidAt(1, 1))
    .expect(job(1).status == "failed" and units.forall(p => result(p).job == 0) and M::yS5)
    .then(M::SettleLostAt(1)).expect(result(1).outcome == "failed" and result(1).exceptional
      and result(2).job == 0 and result(3).job == 0 and M::safety)

  // Y-S6: a new plan can exist while an earlier generation remains unsettled.
  // Test non-runnable batch exclusivity separately from mixed-mode exclusion.
  action finishedBatch = fresh.then(M::EnqueueBatchAt).then(completeBatch(1))
    .then(M::NewCommitAt).then(plan)
    .expect(job(1).status == "finished" and not(job(1).settled) and not(M::s.plan.dispatched))
    .then(M::EnqueueBatchAt.fail())

  action signingBatch = fresh.then(M::EnqueueBatchAt).then(buildAll(1))
    .then(M::BeginSigningAt(1)).then(M::NewCommitAt).then(plan)
    .expect(job(1).status == "signing" and not(job(1).settled) and not(M::s.plan.dispatched))
    .then(M::EnqueueBatchAt.fail())

  action mixedModes = oneFinished.then(M::NewCommitAt).then(plan)
    .expect(job(1).mode == "precise" and not(job(1).settled) and not(M::s.plan.dispatched))
    .then(M::EnqueueBatchAt.fail())

  // Y-S7: work arriving during a planning attempt needs a subsequent attempt.
  action runningPlan = M::InitAt(Set(), Set(), 1).then(M::StartPlanAt)
    .then(M::NewCommitAt).then(M::CommitPlanAt(1)).then(M::IngestPlanAt(1))
    .expect(M::s.context == 2 and M::s.plan.context == 1 and M::s.pending and M::safety)
  action finishPendingPlan = runningPlan.then(plan)
    .expect(M::s.plan.context == 2 and not(M::s.pending) and M::safety)

  action dependencyRecovery = M::InitAt(Set(1), Set(), 0).then(plan)
    .then(buildBatch(1)).then(plan)
    .expect(M::quiet and status(1) == "failed" and status(2) == "blocked" and status(3) == "blocked")
    .then(M::NewCommitAt).then(plan).then(rootWave(2))
  action finishRecovery = dependencyRecovery.then(leafWave(3)).then(plan)
    .expect(M::obsDependencyRecovered and M::quiet
      and units.forall(p => status(p) == "succeeded") and M::safety)

  action lostJob = fresh.then(M::EnqueueWaveAt).then(M::CancelAt(1))
    .expect(job(1).status == "cancelled" and not(job(1).settled) and not(M::quiet) and M::yS7)
    .then(M::SettleLostAt(1))
    .expect(M::s.lastSettled.id == 1 and M::s.pending and result(1).outcome == "failed")
  action finishLostJob = lostJob.then(plan).expect(M::quiet and status(1) == "failed"
    and status(2) == "blocked" and result(1).exceptional and M::safety)

  action brokenContext = M::InitAt(Set(), Set(), 2).then(M::StartPlanAt)
    .then(M::NewCommitAt).then(M::CommitPlanAt(1)).then(M::IngestPlanAt(1)).then(plan)
    .expect(M::s.plan.context == 2 and M::quiet
      and units.forall(p => status(p) == "broken") and M::safety)

  // Compare the whole job disposition, not only the edge audit bit.
  action doneIsTerminal = oneImported.then(M::ReopenAt(1))
    .expect(M::s.lastSettled.id == 1 and M::s.lastSettled.status == "done"
      and not(M::s.jobs.keys().contains(1)) and result(1).job == 1 and M::safety)

  // Y-S9: normal replanning retains an unchanged failure; Retry is explicit
  // authorization to build the same signature again.
  action held = M::InitAt(Set(1), Set(), 0).then(plan).then(rootWave(1))
    .expect(activeSignature(1) == result(1).actual and result(1).outcome == "failed")
  action failureHeld = held
    .expect(status(1) == "failed" and M::quiet and M::safety).then(M::EnqueueWaveAt.fail())
  action retryFailed = fresh.then(M::EnqueueWaveAt).then(M::ClaimAt(1)).then(M::TransientFailAt(1, 1))
    .then(M::CommitAt(1, 1)).then(M::ImportAt(1, 1)).then(plan)
    .expect(M::quiet and status(1) == "failed" and result(1).exceptional)
    .then(M::RetryAt(1)).then(plan).then(rootWave(2)).then(leafWave(3)).then(plan)
    .expect(M::quiet and M::safety and result(1).job == 2 and not(result(1).exceptional)
      and activeSignature(1) == M::signature(1, 1) and units.forall(p => status(p) == "succeeded"))

  // All dependents already have valid output at the canonical hash, so
  // collapsing the new library hash avoids an otherwise necessary leaf wave.
  action unihashCut = M::InitAt(Set(), Set(1), 0).then(plan).then(buildBatch(1)).then(plan)
    .then(M::NewCommitAt).then(plan).then(M::EnqueueWaveAt).then(claimRoot(2))
    .then(M::UnihashChangeAt(1))
    .then(M::CommitAt(2, 1)).then(M::ImportAt(2, 1)).then(plan)
    .expect(M::quiet and M::obsUnihashCut and M::safety
      and result(1).job == 2 and activeSignature(1) == M::signature(2, 1)
      and result(2).job == 1 and result(3).job == 1
      and activeSignature(2) == M::signature(1, 2) and activeSignature(3) == M::signature(1, 3)
      and units.forall(p => status(p) == "succeeded"))

}

module yocto_test_modes {
  import yocto_bounds.SIM from "./yocto"
  import yocto_core.* from "./yocto"
  import yocto_schedules.planFor from "./yocto"
  pure val batchOnly = SIM.with("modes", Set("batch"))
  pure val preciseOnly = SIM.with("modes", Set("precise"))
  import yocto_model(C = batchOnly, BUG = "none") as B from "./yocto"
  import yocto_model(C = preciseOnly, BUG = "none") as P from "./yocto"
  import yocto_model(C = SIM, BUG = "none") as X from "./yocto"

  pure def finish(id: int): List[Event] = List(ev("Commit", id, 1), ev("Import", id, 1))
  pure def runUnit(id: int, p: int): List[Event] =
    List(jobEv("Claim", id), ev("BuildUnit", id, p)).concat(finish(id))
  pure def batchRound(id: int): List[Event] = List(at("EnqueueBatch", 1), jobEv("Claim", id),
    ev("BuildUnit", id, 1), ev("BuildUnit", id, 2), ev("BuildUnit", id, 3)).concat(finish(id))
  pure def preciseRound(id: int, task: int): List[Event] =
    List(at("EnqueueWave", 1)).concat(runUnit(id, 1)).concat(planFor(task))
      .append(at("EnqueueWave", 1)).concat(runUnit(id + 1, 2)).concat(runUnit(id + 2, 3))
  pure def nextPlan(task: int): List[Event] = List(act("NewCommit")).concat(planFor(task))
  pure val bFirst = planFor(1).concat(batchRound(1)).concat(planFor(2))
  pure val bSecond = nextPlan(3).concat(batchRound(2)).concat(planFor(4))
  pure val pFirst = planFor(1).concat(preciseRound(1, 2)).concat(planFor(3))
  pure val pSecond = nextPlan(4).concat(preciseRound(4, 5)).concat(planFor(6))
  pure val xSecond = nextPlan(4).concat(batchRound(4)).concat(planFor(5))

  // These projections exclude execution history, which legitimately differs
  // across modes. The fixture has one independent leaf fail in context 1.
  pure def projection(x: State, context: int): bool =
    units(SIM).forall(p => expected(x, p) == context and
      classifyIn(x, p, "none") == (if (context == 1 and p == 2) "failed" else "succeeded"))
  run batchEquivalenceTest = B::InitAt(Set(2), Set(), 0)
    .then(bFirst.length().reps(i => B::takeEvent(bFirst.nth(i))))
    .expect(B::quiet and B::safety and projection(B::s, 1))
    .then(bSecond.length().reps(i => B::takeEvent(bSecond.nth(i))))
    .expect(B::quiet and B::safety and projection(B::s, 2))
  run preciseEquivalenceTest = P::InitAt(Set(2), Set(), 0)
    .then(pFirst.length().reps(i => P::takeEvent(pFirst.nth(i))))
    .expect(P::quiet and P::safety and projection(P::s, 1))
    .then(pSecond.length().reps(i => P::takeEvent(pSecond.nth(i))))
    .expect(P::quiet and P::safety and projection(P::s, 2))
  run mixedEquivalenceTest = X::InitAt(Set(2), Set(), 0)
    .then(pFirst.length().reps(i => X::takeEvent(pFirst.nth(i))))
    .expect(X::quiet and X::safety and projection(X::s, 1))
    .then(xSecond.length().reps(i => X::takeEvent(xSecond.nth(i))))
    .expect(X::quiet and X::safety and projection(X::s, 2) and X::obsPreciseToBatch)
}

module yocto_test_m3 {
  import yocto_bounds.SIM from "./yocto"
  import yocto_core.* from "./yocto"
  pure val M3 = SIM.with("packages", 4).with("maxWaves", 1).with("maxRounds", 2)
  pure val BATCH = M3.with("modes", Set("batch"))
  import yocto_model(C = M3, BUG = "none") as M from "./yocto"
  import yocto_model(C = BATCH, BUG = "none") as B from "./yocto"

  action plan = M::StartPlanAt.then(M::CommitPlanAt(M::s.planner.attempt))
    .then(M::IngestPlanAt(M::s.epoch))
  action batchPlan = B::StartPlanAt.then(B::CommitPlanAt(B::s.planner.attempt))
    .then(B::IngestPlanAt(B::s.epoch))
  pure def successfulM3Projection(x: State): bool = units(M3).forall(p =>
    expected(x, p) == 1 and classifyIn(x, p, "none") == "succeeded")

  run partialSettlementFallbackTest = M::InitAt(Set(), Set(), 0).then(plan)
    .then(M::EnqueueWaveAt)
    .expect(M::s.jobs.get(1).units == Set(1) and M::s.jobs.get(2).units == Set(4)
      and M::s.preciseWaves.get(1) == 1 and M::s.batchRounds.get(1) == 0)
    .then(M::ClaimAt(1)).then(M::BuildUnitAt(1, 1)).then(M::CommitAt(1, 1)).then(M::ImportAt(1, 1))
    .then(plan)
    .expect(not(can(M::s, at("EnqueueBatch", 1), M3, "none"))
      and not(can(M::s, at("EnqueueWave", 1), M3, "none")))
    .then(M::ClaimAt(2)).then(M::BuildUnitAt(2, 4)).then(M::CommitAt(2, 1)).then(M::ImportAt(2, 1))
    .expect(not(can(M::s, at("EnqueueBatch", 1), M3, "none")))
    .then(plan)
    .expect(not(can(M::s, at("EnqueueWave", 1), M3, "none")))
    .then(M::EnqueueBatchAt)
    .expect(M::s.batchRounds.get(1) == 1 and M::s.preciseWaves.get(1) == 1
      and M::s.jobs.get(3).units == Set(2, 3))
    .then(M::ClaimAt(3)).then(M::BuildUnitAt(3, 2)).then(M::BuildUnitAt(3, 3))
    .then(M::CommitAt(3, 1)).then(M::ImportAt(3, 1)).then(plan)
    .expect(M::quiet and M::safety and successfulM3Projection(M::s)
      and not(can(M::s, at("EnqueueWave", 1), M3, "none")))

  run allBatchProjectionTest = B::InitAt(Set(), Set(), 0).then(batchPlan)
    .then(B::EnqueueBatchAt).then(B::ClaimAt(1))
    .then(B::BuildUnitAt(1, 1)).then(B::BuildUnitAt(1, 2))
    .then(B::BuildUnitAt(1, 3)).then(B::BuildUnitAt(1, 4))
    .then(B::CommitAt(1, 1)).then(B::ImportAt(1, 1)).then(batchPlan)
    .expect(B::quiet and B::safety and successfulM3Projection(B::s))
}

module yocto_test_mutants {
  import yocto_bounds.TLC from "./yocto"
  import yocto_schedules as Path from "./yocto"
  // Direct instances are intentional: the TypeScript test evaluator caches
  // constant bindings of a nested parameterized import across its outer instances.
  import yocto_model(C = TLC, BUG = "commit_stale_attempt") as StaleCommit from "./yocto"
  import yocto_model(C = TLC, BUG = "plan_stale_attempt") as StalePlan from "./yocto"
  import yocto_model(C = TLC, BUG = "plan_stale_task") as StaleTask from "./yocto"
  import yocto_model(C = TLC, BUG = "ingest_stale_epoch") as StaleEpoch from "./yocto"
  import yocto_model(C = TLC, BUG = "ingest_out_of_order") as OutOfOrder from "./yocto"
  import yocto_model(C = TLC, BUG = "adopt_old_plan") as AdoptOld from "./yocto"
  import yocto_model(C = TLC, BUG = "success_on_mismatch") as Mismatch from "./yocto"
  import yocto_model(C = TLC, BUG = "confirm_mismatched_signature") as WrongConfirmation from "./yocto"
  import yocto_model(C = TLC, BUG = "reimport_appends") as Reimport from "./yocto"
  import yocto_model(C = TLC, BUG = "split_import") as Split from "./yocto"
  import yocto_model(C = TLC, BUG = "omit_result_row") as MissingRow from "./yocto"
  import yocto_model(C = TLC, BUG = "foreign_unit") as Foreign from "./yocto"
  import yocto_model(C = TLC, BUG = "runnable_key_only") as Runnable from "./yocto"
  import yocto_model(C = TLC, BUG = "mixed_modes") as Mixed from "./yocto"
  import yocto_model(C = TLC, BUG = "coalesce_into_running") as Coalesce from "./yocto"
  import yocto_model(C = TLC, BUG = "blocked_is_sticky") as Sticky from "./yocto"
  import yocto_model(C = TLC, BUG = "lost_job_unsettled") as Lost from "./yocto"
  import yocto_model(C = TLC, BUG = "reopen_done_job") as Reopen from "./yocto"
  import yocto_model(C = TLC, BUG = "failure_not_held") as Unheld from "./yocto"

  run commitStaleAttemptCounterexampleTest = StaleCommit::InitAt(Set(), Set(), 0)
    .then(Path::staleCommit.length().reps(i => StaleCommit::takeEvent(Path::staleCommit.nth(i))))
    .expect(not(StaleCommit::yS1))
  run planStaleAttemptCounterexampleTest = StalePlan::InitAt(Set(), Set(), 0)
    .then(Path::stalePlan.length().reps(i => StalePlan::takeEvent(Path::stalePlan.nth(i))))
    .expect(not(StalePlan::yS1))
  action commitStaleTask(oldId: int): bool = StaleTask::CommitPlanFor(oldId, 1).then(StaleTask::IngestPlanAt(1))
    .then(StaleTask::NewCommitAt).then(StaleTask::StartPlanAt)
    .expect(StaleTask::s.planner.id != oldId and StaleTask::s.planner.attempt == 1)
    .then(StaleTask::CommitPlanFor(oldId, 1))
    .expect(StaleTask::s.planner.status == "succeeded" and not(StaleTask::yS1))
  run planStaleTaskCounterexampleTest = StaleTask::InitAt(Set(), Set(), 0).then(StaleTask::StartPlanAt)
    .expect(StaleTask::s.planner.attempt == 1).then(commitStaleTask(StaleTask::s.planner.id))
  run ingestStaleEpochCounterexampleTest = StaleEpoch::InitAt(Set(), Set(), 0)
    .then(Path::staleEpoch.length().reps(i => StaleEpoch::takeEvent(Path::staleEpoch.nth(i))))
    .expect(not(StaleEpoch::yS1))
  run ingestOutOfOrderCounterexampleTest = OutOfOrder::InitAt(Set(), Set(), 0)
    .then(Path::outOfOrder.length().reps(i => OutOfOrder::takeEvent(Path::outOfOrder.nth(i))))
    .expect(OutOfOrder::s.plan.context == 1 and not(OutOfOrder::yS2))
  run adoptOldPlanCounterexampleTest = AdoptOld::InitAt(Set(), Set(), 0)
    .then(Path::oldPlan.length().reps(i => AdoptOld::takeEvent(Path::oldPlan.nth(i))))
    .expect(AdoptOld::s.results.get(1).job == 1 and not(AdoptOld::yS2))
  run successOnMismatchCounterexampleTest = Mismatch::InitAt(Set(), Set(1), 0)
    .then(Path::mismatch.length().reps(i => Mismatch::takeEvent(Path::mismatch.nth(i))))
    .expect(Mismatch::s.results.get(2).actual == 1 and Mismatch::s.results.get(2).lastSuccess == 2 and
      Mismatch::classify(2) == "succeeded" and not(Mismatch::yS3))
  run confirmMismatchedSignatureCounterexampleTest = WrongConfirmation::InitAt(Set(), Set(), 0)
    .then(Path::confirmMismatch.length().reps(i => WrongConfirmation::takeEvent(Path::confirmMismatch.nth(i))))
    .expect(WrongConfirmation::s.results.get(1).actual == 1 and WrongConfirmation::s.results.get(1).lastSuccess == 2 and
      WrongConfirmation::classify(1) == "succeeded" and not(WrongConfirmation::yS3))
  run reimportAppendsCounterexampleTest = Reimport::InitAt(Set(), Set(), 0)
    .then(Path::reimport.length().reps(i => Reimport::takeEvent(Path::reimport.nth(i))))
    .expect(Reimport::s.settleSeq == 2 and not(Reimport::yS4))
  run splitImportCounterexampleTest = Split::InitAt(Set(), Set(), 0)
    .then(Path::split.length().reps(i => Split::takeEvent(Path::split.nth(i))))
    .expect(Split::s.lastSettled.status == "done" and Split::s.results.get(2).job == 0 and not(Split::yS5))
  run omitResultRowCounterexampleTest = MissingRow::InitAt(Set(), Set(), 0)
    .then(Path::doneBatch.length().reps(i => MissingRow::takeEvent(Path::doneBatch.nth(i))))
    .expect(MissingRow::s.lastSettled.status == "done" and MissingRow::s.lastSettled.applied == Set(1, 2) and
      MissingRow::s.results.get(2).job == 0 and not(MissingRow::yS5))
  run foreignUnitCounterexampleTest = Foreign::InitAt(Set(), Set(), 0)
    .then(Path::foreign.length().reps(i => Foreign::takeEvent(Path::foreign.nth(i))))
    .expect(Foreign::s.results.get(2).job == 1 and not(Foreign::yS5))
  run runnableKeyOnlyCounterexampleTest = Runnable::InitAt(Set(), Set(), 0)
    .then(Path::runnableOnly.length().reps(i => Runnable::takeEvent(Path::runnableOnly.nth(i))))
    .expect(Runnable::s.jobs.get(1).status == "finished" and not(Runnable::yS6))
  run mixedModesCounterexampleTest = Mixed::InitAt(Set(), Set(), 0)
    .then(Path::mixed.length().reps(i => Mixed::takeEvent(Path::mixed.nth(i))))
    .expect(Mixed::s.jobs.get(1).mode == "precise" and Mixed::s.jobs.get(2).mode == "batch" and not(Mixed::yS6))
  run coalesceIntoRunningCounterexampleTest = Coalesce::InitAt(Set(), Set(), 1)
    .then(Coalesce::StartPlanAt).then(Coalesce::NewCommitAt)
    .then(Coalesce::CommitPlanAt(1)).then(Coalesce::IngestPlanAt(1))
    .expect(Coalesce::quiet and Coalesce::s.plan.context == 1 and not(Coalesce::yS7))
  run blockedIsStickyCounterexampleTest = Sticky::InitAt(Set(1), Set(), 0)
    .then(Path::sticky.length().reps(i => Sticky::takeEvent(Path::sticky.nth(i))))
    .expect(Sticky::classify(1) == "succeeded" and Sticky::classify(2) == "blocked" and not(Sticky::yS7))
  run lostJobUnsettledCounterexampleTest = Lost::InitAt(Set(), Set(), 0)
    .then(Path::lost.length().reps(i => Lost::takeEvent(Path::lost.nth(i))))
    .expect(Lost::quiet and Lost::s.results.get(1).job == 0 and not(Lost::yS7))
  run reopenDoneJobCounterexampleTest = Reopen::InitAt(Set(), Set(), 0)
    .then(Path::reopen.length().reps(i => Reopen::takeEvent(Path::reopen.nth(i))))
    .expect(Reopen::s.jobs.get(1).status == "scheduled" and not(Reopen::yS8))
  run failureNotHeldCounterexampleTest = Unheld::InitAt(Set(1), Set(), 0)
    .then(Path::notHeld.length().reps(i => Unheld::takeEvent(Path::notHeld.nth(i))))
    .expect(Unheld::s.jobs.get(2).units.contains(1) and not(Unheld::yS9))
}
