module worker_test {
  import lifecycle.* from "./lifecycle"
  import worker_replay_paths.* from "./replay"
  import worker_mutation_paths.* from "./worker"

  type Trace = { last: State, legal: bool, safe: bool }
  pure def follow(s: State, path: List[Event], bug: str): Trace =
    path.foldl({ last: s, legal: true, safe: true }, (trace, e) => {
      val p = trace.last
      if (not(trace.legal) or not(can(p, e))) trace.with("legal", false)
      else {
        val q = advance(p, e, bug)
        { last: q, legal: true, safe: trace.safe and safetyOf(q) }
      }
    })
  pure def trace(s: State, path: List[Event]): Trace = follow(s, path, "none")
  pure val one: State = initial(1, false)
  pure val kube: State = initial(1, true)
  pure val openWork = List(act("Welcome"), at("Assign", 1))
  pure val retry = List(act("Disconnect"), act("Retry"), act("Welcome"))
  pure val tickTwice = List(act("Tick"), act("Tick"))
  pure val tickThrice = tickTwice.append(act("Tick"))
  pure val queuedWork = List(at("Finish", 1), at("Queue", 1))
  pure val clearedWork = queuedWork.append(at("Receipt", 1))

  run replayWitnessesTest = {
    val idle = trace(initial(2, false), idlePath)
    val busy = trace(initial(2, false), busyPath)
    val resumed = trace(initial(2, false), resumePath)
    assert(idle.legal and idle.safe and idle.last.mode == "Exited" and terminationCode(idle.last) == 0
      and busy.legal and busy.safe and busy.last.mode == "Exited" and terminationCode(busy.last) == 1
      and resumed.legal and resumed.safe and resumed.last.mode == "Exited" and terminationCode(resumed.last) == 1
      and resumed.last.session == 2)
  }

  run drainWithdrawsAndRefusesAdmissionTest = {
    val t = trace(initial(2, false), opening.concat(List(
      at("Assign", 1), act("AdminDrain"), act("Withdraw"), act("HostDrain"), act("AdminDrain"))))
    val p = t.last
    assert(t.legal and t.safe and p.source == "Host" and terminationCode(p) == 1
      and p.withdrawn and p.ready == 0 and p.mode == "Draining" and occupied(p) == 1
      and not(can(p, act("Ready"))) and not(can(p, at("Assign", 2))))
  }

  run twoBusyDrainWaitsForBothReceiptsTest = {
    val busy = trace(initial(2, false), openWork.concat(List(at("Assign", 2), act("AdminDrain"),
      at("Finish", 1), at("Queue", 1), at("Finish", 2), at("Queue", 2), act("Check"))))
    val partial = trace(busy.last, List(at("Receipt", 2), act("Check")))
    val closed = trace(partial.last, List(at("Receipt", 1), act("Check"), act("Tick"), act("Tick"), act("Close")))
    assert(busy.legal and busy.safe and occupied(busy.last) == 2 and running(busy.last) == 0
      and busy.last.mode == "Draining" and busy.last.withdrawn
      and partial.legal and partial.safe and occupied(partial.last) == 1 and partial.last.mode == "Draining"
      and closed.legal and closed.safe and closed.last.mode == "Exited" and terminationCode(closed.last) == 0)
  }

  run repeatedDisconnectAndLateReceiptTest = {
    val queued = trace(one, openWork.concat(List(act("HostDrain"))).concat(queuedWork))
    val once = trace(queued.last, retry.concat(List(grant("Resume", 1, 2), at("Queue", 1),
      at("OldSessionReceipt", 1))))
    val twice = trace(once.last, retry.concat(retry))
    val expired = trace(twice.last, tickTwice.concat(List(at("Expire", 1), at("Queue", 1), at("Receipt", 1))))
    assert(queued.legal and queued.safe and queued.last.first.queued
      and once.legal and once.safe and once.last.first.queued and once.last.first.generation == 2
      and twice.legal and twice.safe and twice.last.mode == "Draining" and twice.last.source == "Host"
      and twice.last.session == 2 and twice.last.first.work == "Finished" and not(twice.last.first.queued)
      and not(can(twice.last, grant("Resume", 1, 2))) and not(can(twice.last, at("Receipt", 1)))
      and expired.legal and expired.safe and occupied(expired.last) == 0)
  }

  run tokenBoundaryAndSendFailureTest = {
    val a = trace(one, tickTwice)
    val b = trace(a.last, List(act("Tick")))
    val c = trace(b.last, List(act("Tick")))
    val serving = trace(a.last, List(act("Welcome"), act("Tick")))
    val f = trace(one, List(act("Welcome"), act("Ready"), act("AdminDrain"), act("SendFailure"),
      act("Retry"), act("Welcome"), act("Check")))
    assert(a.legal and a.safe and can(a.last, act("Welcome")) and not(can(a.last, act("TokenExpired")))
      and serving.legal and serving.safe and online(serving.last) and serving.last.token == 0
      and not(can(serving.last, act("Ready"))) and can(serving.last, act("TokenExpired"))
      and b.legal and b.safe and b.last.token == 0 and can(b.last, act("TokenExpired"))
      and not(can(b.last, act("Welcome")))
      and c.legal and c.safe and c.last.token == -1 and can(c.last, act("TokenExpired"))
      and not(can(c.last, act("Welcome")))
      and f.legal and f.safe and f.last.session == 2 and f.last.withdrawn
      and f.last.mode == "Closing" and terminationCode(f.last) == 0)
  }

  run signalEscalationAndDiscardWaitTest = {
    val grace = trace(one, openWork.append(act("Signal")))
    val report = trace(grace.last, List(act("Signal"), act("Check")))
    val discard = trace(report.last, tickTwice.append(act("Check")))
    val closed = trace(discard.last, List(at("Finish", 1), act("Check"), act("Eof")))
    assert(grace.legal and grace.safe and grace.last.mode == "Grace" and grace.last.timer == 2
      and report.legal and report.safe and report.last.mode == "Reporting" and report.last.timer == 2
      and discard.legal and discard.safe and discard.last.mode == "Discarding"
      and discard.last.first.lease == "Rejected" and not(expectsExit(discard.last))
      and closed.legal and closed.safe and closed.last.mode == "Exited")
  }

  run handshakeUpgradeExitsNonzeroTest = {
    val t = trace(one, List(act("Upgrade"), act("Check")))
    assert(t.legal and t.safe and t.last.mode == "Exited" and terminationCode(t.last) != 0)
  }

  run permanentOfflineAndExecutorStallWitnessTest = {
    val offline = trace(one, openWork.concat(List(act("AdminDrain"), act("Disconnect"),
      at("Finish", 1))).concat(tickThrice).concat(List(at("Expire", 1), act("Check"))))
    val reconnect = List(act("TokenExpired"), act("Retry"), act("Welcome"), act("Check"))
    val blockedRunner = trace(one, openWork.concat(List(act("HostDrain"), act("Check")))
      .concat(tickThrice).append(at("Expire", 1)).concat(reconnect))
    val cycle = trace(blockedRunner.last, List(act("Heartbeat")).concat(tickThrice).concat(reconnect))
    assert(offline.legal and offline.safe and offline.last.mode == "Draining"
      and occupied(offline.last) == 1 and not(can(offline.last, at("Queue", 1)))
      and advance(offline.last, act("Check"), "none") == offline.last
      and blockedRunner.legal and blockedRunner.safe and blockedRunner.last.mode == "Draining"
      and running(blockedRunner.last) == 1
      and cycle.legal and cycle.safe and cycle.last == blockedRunner.last)
  }

  run failedReportSendRetainsTerminalUntilLocalReceiptTest = {
    val failed = trace(one, openWork.concat(List(act("AdminDrain"), act("Withdraw"),
      at("Finish", 1), act("SendFailure"))))
    val requeued = trace(failed.last, List(act("Retry"), act("Welcome"), grant("Resume", 1, 2), at("Queue", 1)))
    val cleared = trace(requeued.last, List(at("Receipt", 1), act("Check"), act("Eof")))
    assert(failed.legal and failed.safe and failed.last.link == "Backoff"
      and failed.last.first.work == "Finished" and not(failed.last.first.queued)
      and requeued.legal and requeued.safe and requeued.last.first.queued and occupied(requeued.last) == 1
      and cleared.legal and cleared.safe and cleared.last.mode == "Exited" and terminationCode(cleared.last) == 0)
  }

  run oldAttemptCannotReleaseNewAttemptTest = {
    val old = trace(one, openWork.concat(clearedWork))
    val newer = trace(old.last, List(at("Assign", 1)).concat(queuedWork).append(at("OldAttemptReceipt", 1)))
    assert(old.legal and old.safe and occupied(old.last) == 0
      and newer.legal and newer.safe and newer.last.first.attempt == 2 and newer.last.first.queued
      and occupied(newer.last) == 1)
  }

  run kubeStartsThenPreservesAndRecoversTest = {
    val runningJob = trace(kube, openWork.concat(List(at("Started", 1), at("ReportStart", 1))))
    val preserved = trace(runningJob.last, List(act("Signal"), act("Check")))
    val recovered = trace(preserved.last, List(act("Recover"), act("Welcome"), grant("Resume", 1, 2)))
    val reported = trace(recovered.last, List(at("ReportStart", 1)).concat(clearedWork))
    assert(runningJob.legal and runningJob.safe and runningJob.last.first.start == "Reported"
      and preserved.legal and preserved.safe and preserved.last.mode == "Exited"
      and preserved.last.first.work == "Running"
      and recovered.legal and recovered.safe and recovered.last.first.attempt == 1
      and recovered.last.first.generation == 2 and running(recovered.last) == 1
      and recovered.last.first.start == "Scheduled"
      and reported.legal and reported.safe and occupied(reported.last) == 0)
  }

  run kubeForgetFailureCannotClearTest = {
    val t = trace(kube, openWork.concat(queuedWork).append(at("ForgetFailure", 1)))
    val p = trace(t.last, List(act("Recover")))
    assert(t.legal and t.safe and t.last.mode == "Exited" and t.last.failed
      and terminationCode(t.last) != 0 and t.last.first.queued and occupied(t.last) == 1
      and p.legal and p.safe and running(p.last) == 1 and p.last.first.attempt == 1)
  }

  run kubeSaveAndLeasePersistenceFailuresTest = {
    val save = trace(kube, List(act("Welcome"), at("SaveFailure", 1)))
    val lease = trace(kube, openWork.append(grant("PersistLeaseFailure", 1, 2)))
    assert(save.legal and save.safe and save.last.mode == "Exited" and save.last.failed
      and occupied(save.last) == 0
      and lease.legal and lease.safe and lease.last.mode == "Exited" and lease.last.failed
      and lease.last.first.generation == 1 and occupied(lease.last) == 1)
  }

  run kubeRejectedLeaseReceiptIsGenerationFencedTest = {
    val rejected = trace(kube, openWork.concat(List(at("Unschedulable", 1), at("Queue", 1))))
    val newer = trace(rejected.last, List(grant("Renew", 1, 2)))
    val requeued = trace(newer.last, List(at("Queue", 1), at("OldLeaseReceipt", 1)))
    val cleared = trace(requeued.last, List(grant("Receipt", 1, 2)))
    assert(rejected.legal and rejected.safe and rejected.last.first.queued
      and newer.legal and newer.safe and not(newer.last.first.queued) and occupied(newer.last) == 1
      and requeued.legal and requeued.safe and requeued.last.first.queued
      and not(can(requeued.last, grant("Receipt", 1, 1)))
      and cleared.legal and cleared.safe and occupied(cleared.last) == 0)
  }

  run kubeRetiresUnqueuedRejectedUnschedulableTest = {
    val t = trace(kube, openWork.concat(List(act("AdminDrain"),
      at("Unschedulable", 1), at("CancelDiscard", 1))))
    val retired = trace(t.last, List(at("Retire", 1), act("Check"), act("Eof")))
    assert(t.legal and t.safe and not(can(t.last, at("Queue", 1))) and occupied(t.last) == 1
      and retired.legal and retired.safe and occupied(retired.last) == 0 and retired.last.mode == "Exited")
  }

  run finishedReceiptSurvivesLeaseBumpTest = {
    val queued = trace(one, openWork.concat(queuedWork).append(grant("Renew", 1, 2)))
    val cleared = trace(queued.last, List(grant("Receipt", 1, 1)))
    assert(queued.legal and queued.safe and queued.last.first.queued
      and queued.last.first.generation == 2
      and cleared.legal and cleared.safe and occupied(cleared.last) == 0)
  }

  run oldEmptyDrainHeartbeatCounterexampleTest = {
    val old = follow(one, emptyLoop.append(act("Check")), "empty_loop")
    val fixed = trace(one, emptyLoop)
    assert(old.legal and not(old.safe) and old.last.mode == "Draining" and online(old.last)
      and occupied(old.last) == 0 and fixed.legal and fixed.safe and fixed.last.mode == "Closing")
  }
}
