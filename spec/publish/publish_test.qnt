module publish_test {
  import publish_core.* from "./publish"
  import publish_bounds.* from "./publish"
  import schedules.* from "./publish"
  import publish_schema.* from "./schema"
  import signing_view.* from "./view"

  pure def good(t: Trace): bool = t.legal and safe(t.last)
  pure val publishedOne = signedImport(1).concat(flipAt(1)).append(at("Ack", 1))
  pure val expiry = seqFor(1, ["Tick", "Tick", "Reap"])
  pure val retry = digest(1, 1).concat(expiry).append(event("Claim", 2, 1))
  pure val exhausted = retry.concat(expiry).append(at("Import", 1))
  pure val failed = signedImport(1).concat(beginAt(1)).append(at("Fail", 1))
  pure val publishedBoth = signedImport(1).concat(signedImport(2)).concat(flipAt(1)).append(at("Ack", 1))
  pure val withdrawalRace = publishedBoth.append(withdrawal(1)).concat(beginAt(1))
    .append(at("Stage", 1)).append(withdrawal(2)).concat(seqFor(1, ["Meta", "SignMeta", "Seal"]))
  pure val withdrawalAck = withdrawalRace.concat(seqFor(1, ["Switch", "Flip", "Ack"]))

  run pS1WitnessTest = {
    val t = replay(TLC, publishedOne.concat(signedImport(2)).concat(sealAt(2)).append(at("Switch", 2)))
    assert(good(t) and t.last.pub.current == 1 and t.last.pub.pg == 3 and ps1(t.last.pub))
  }
  run pS2WitnessTest = {
    val t = replay(SIM, digest(1, 1).concat(seqFor(1, ["WriteBack", "Prepare", "SignParams",
      "SignDigest", "WriteBack", "Complete", "Import"])).concat(flipAt(1)))
    assert(good(t) and t.last.sign.jobs.get(1).signed == ids and visible(t.last.pub) == 1)
  }
  run backendFailureTest = {
    val t = replay(TLC, seqFor(1, ["Claim", "Prepare", "SignParams", "BackendError"]))
    assert(good(t) and t.last.sign.jobs.get(1).signed == Set() and not(signerOk(t.last.sign))
      and not(enabledEvent(t.last, at("WriteBack", 1), TLC)) and requested(t.last.pub) == 0)
  }
  run pS3WitnessTest = {
    val t = replay(TLC, retry.concat(seqFor(1, ["WriteBack", "Complete"]))
      .concat(seqFor(2, ["Prepare", "Complete"])).append(at("Import", 1)))
    val row = t.last.sign.jobs.get(1)
    assert(good(t) and t.last.sign.lateWrite and row.finishes == 1 and row.attempt == 2
      and row.archive == "success" and ps3(t.last.sign))
  }
  run completeFailWitnessTest = {
    val t = replay(SIM, digest(1, 1).concat(seqFor(1, ["WriteBack", "Prepare",
      "CompleteFail", "Import"])))
    val row = t.last.sign.jobs.get(1)
    assert(good(t) and row.task == "failed" and row.finishes == 1 and row.attempt == 1
      and row.archive == "failure" and row.signed == Set(1) and row.linked == Set()
      and requested(t.last.pub) == 0 and ps2Sign(t.last.sign) and ps3(t.last.sign))
  }
  run completeFailFencesTest = {
    val claimed = [event("Claim", 1, 1)]
    val expired = replay(TLC, claimed.concat(seqFor(1, ["Tick", "Tick", "CompleteFail"])))
    val reassigned = replay(TLC, claimed.concat(expiry)
      .concat([event("Claim", 2, 1), at("CompleteFail", 1)]))
    val cancelled = replay(TLC, claimed.concat(seqFor(1, ["CancelJob", "CompleteFail"])))
    val old = expired.last.sign.jobs.get(1)
    val current = reassigned.last.sign.jobs.get(1)
    val stopped = cancelled.last.sign.jobs.get(1)
    assert(good(expired) and old.task == "running" and old.lease == 0 and old.finishes == 0
      and good(reassigned) and current.task == "running" and current.attempt == 2
      and current.lease == signLeaseTicks and current.finishes == 0
      and good(cancelled) and stopped.task == "cancelled" and stopped.finishes == 0
      and not(enabledEvent(cancelled.last, at("Import", 1), TLC)))
  }
  run signRecoveryTest = {
    val t = replay(TLC, digest(1, 1).concat(seqFor(1, ["WriteBack", "SignCrash", "SignRestart",
      "SignRecover"])).concat(expiry).concat(seqFor(1, ["Claim", "Prepare", "Complete", "Import"])))
    assert(good(t) and t.last.sign.jobs.get(1).attempt == 2 and imported(t.last.sign) == 1)
  }
  run pS4WitnessTest = {
    val t = replay(TLC, noCas)
    assert(good(t) and t.last.pub.pg == 0 and t.last.pub.generation == 2 and ps4(t.last.pub))
  }
  run pS5WitnessTest = {
    val before = replay(TLC, sealedOne.append(at("Tick", 1)))
    val after = replay(TLC, unlocked)
    assert(good(before) and not(enabledEvent(before.last, event("GC", 2, 1), TLC))
      and good(after) and after.last.pub.current == 3 and ps5(after.last.pub))
  }
  run pS6WitnessTest = {
    val t = replay(TLC, unlocked)
    assert(good(t) and visible(t.last.pub) == 2 and converged(t.last.pub) and ps6(t.last.pub))
  }
  run pS7WitnessTest = {
    val down = replay(TLC, noRecover)
    val up = replay(TLC, noRecover.concat(seqFor(1, ["Acquire", "RecoverPub"])))
    val pending = replay(TLC, earlyAck)
    assert(good(down) and not(converged(down.last.pub)) and good(up) and visible(up.last.pub) == 1
      and good(pending) and requested(pending.last.pub) == 2 and visible(pending.last.pub) == 1)
  }
  run redeliveryTest = {
    val t = replay(TLC, publishedOne.append(at("Redeliver", 1)))
    assert(good(t) and visible(t.last.pub) == 1 and t.last.pub.generation == 2)
  }
  run withdrawalAfterStageForcesRetryTest = {
    val first = replay(TLC, withdrawalAck)
    val retry = replay(TLC, withdrawalAck.concat(flipAt(2)).append(at("Ack", 2)))
    assert(good(first) and first.last.pub.pgApplied == Set(1) and first.last.pub.pending
      and first.last.pub.snapshots.get(first.last.pub.current).withdrawals == Set(1)
      and good(retry) and retry.last.pub.pgApplied == ids and not(retry.last.pub.pending)
      and retry.last.pub.snapshots.get(retry.last.pub.current).withdrawals == ids)
  }
  run unpublishClearsWithdrawalsAndFencesStaleSwitchTest = {
    val t = replay(TLC, withdrawalAck.concat(sealAt(1)).append(at("Unpublish", 2))
      .append(at("Switch", 1)).append(at("Flip", 2)))
    assert(good(t) and t.last.pub.withdrawals == Set() and t.last.pub.pgApplied == Set()
      and not(t.last.pub.pending) and t.last.pub.pg == 0 and t.last.pub.current == 0)
  }
  run crashAfterLockLossTest = {
    val t = replay(TLC, switchedOne.concat(seqFor(1, ["LockLoss", "CrashPub"]))
      .concat(seqFor(2, ["Acquire", "RecoverPub"])))
    assert(good(t) and converged(t.last.pub) and visible(t.last.pub) == 1)
  }
  run pS8WitnessTest = {
    val signs = [signedImport(1), exhausted, [at("CancelJob", 1)],
      seqFor(1, ["Claim", "CancelJob"]).concat(expiry)].foldl([], (ts, x) => ts.append(replay(TLC, x)))
    val pubs = [publishedOne.concat(signedImport(2)).concat(beginAt(2)),
      failed.concat(beginAt(1)), failed.append(at("Unpublish", 2)),
      signedImport(1).concat(beginAt(1)).append(at("Unpublish", 2)),
      publishedOne.concat(seqFor(2, ["Unpublish", "Flip"])).concat(signedImport(2)).concat(beginAt(1))]
      .foldl([], (ts, x) => ts.append(replay(TLC, x)))
    assert(signs.foldl(true, (ok, t) => ok and good(t)) and pubs.foldl(true, (ok, t) => ok and good(t))
      and signs.foldl(Set(), (es, t) => es.union(signEdges(t.last.sign))) == SIGN_TRANSITIONS
      and pubs.foldl(Set(), (es, t) => es.union(pubEdges(t.last.pub))) == PUB_TRANSITIONS)
  }
  run exhaustedTest = {
    val t = replay(TLC, exhausted)
    assert(good(t) and t.last.sign.jobs.get(1).archive == "failure" and requested(t.last.pub) == 0)
  }
  run pS9WitnessTest = {
    // More deferrals than the entire retry budget, from all three stages.
    val released = seqFor(1, ["Claim", "Defer", "Claim", "Prepare", "Defer",
      "Claim", "Prepare", "SignParams", "Defer"])
    val recovered = replay(TLC, released.concat(signedImport(1)))
    val firstReap = released.append(at("Claim", 1)).concat(expiry)
    val before = replay(TLC, firstReap)
    val after = replay(TLC, firstReap.append(event("Claim", 2, 1)).concat(expiry).append(at("Import", 1)))
    val available = before.last.sign.jobs.get(1)
    val spent = after.last.sign.jobs.get(1)
    assert(good(recovered) and imported(recovered.last.sign) == 1
      and good(before) and available.task == "pending" and available.status == "signing"
      and available.attempt == 4 and available.deferrals == 3 and available.reaped == 1
      and good(after) and spent.archive == "failure" and spent.exhausted
      and spent.attempt == 5 and spent.deferrals == 3 and spent.reaped == signAttempts
      and requested(after.last.pub) == 0)
  }
  run erasedLeaseBreaksViewTest = {
    val t = replay(TLC, [at("Claim", 1)])
    val s = t.last.sign
    val v = liveView(s)
    val bad = v.with("jobs", v.jobs.set(1, v.jobs.get(1).with("lease", 0)))
    assert(good(t) and viewPreserved(s, v) and liveView(bad) == bad
      and not(viewPreserved(s, bad)))
  }
  run deferredClaimsShareViewTest = {
    val release = seqFor(1, ["Claim", "Defer"])
    val three = release.concat(release).concat(release)
    // Keep a stale executor alongside the owner of the new claim.
    val a = replay(TLC, reassignedClaim)
    val b = replay(TLC, release.concat(reassignedClaim))
    val c = replay(TLC, three.concat(reassignedClaim))
    val v = liveView(a.last.sign)
    assert(good(a) and good(b) and good(c)
      and v == liveView(b.last.sign) and v == liveView(c.last.sign)
      and v.executors.get(1).attempt == -1
      and liveSignLease(v.jobs.get(1), v.executors.get(2)))
  }
  run deferFencesTest = {
    val expired = replay(TLC, seqFor(1, ["Claim", "Tick", "Tick", "Defer"]))
    val reassigned = replay(TLC, reassignedClaim.append(at("Defer", 1)))
    val cancelled = replay(TLC, seqFor(1, ["Claim", "CancelJob", "Defer"]))
    val released = replay(TLC, seqFor(1, ["Claim", "Defer", "CancelJob"]))
    val old = expired.last.sign.jobs.get(1)
    val current = reassigned.last.sign.jobs.get(1)
    val stopped = cancelled.last.sign.jobs.get(1)
    val stoppedPending = released.last.sign.jobs.get(1)
    assert(good(expired) and old.task == "running" and old.lease == 0 and old.deferrals == 0
      and good(reassigned) and current.task == "running" and current.attempt == 2
      and current.lease == signLeaseTicks and current.deferrals == 0
      and good(cancelled) and stopped.task == "cancelled" and stopped.deferrals == 0 and stopped.lease == 0
      and good(released) and stoppedPending.task == "cancelled" and stoppedPending.deferrals == 1
      and not(enabledEvent(cancelled.last, at("Import", 1), TLC))
      and not(enabledEvent(released.last, at("Import", 1), TLC)))
  }

  run switchNoCasCounterexampleTest = {
    val t = replay(broken("switch_no_cas"), noCas)
    assert(t.legal and not(ps4(t.last.pub)))
  }
  run pgFirstNoRecoverCounterexampleTest = {
    val t = replay(broken("pg_first_no_recover"), noRecover)
    assert(t.legal and not(ps7(t.last.pub)))
  }
  run flipBeforeSwitchCounterexampleTest = {
    val t = replay(broken("flip_before_switch"), earlyFlip)
    assert(t.legal and not(ps6(t.last.pub)))
  }
  run flipUnlockedCounterexampleTest = {
    val t = replay(broken("flip_unlocked"), unlocked)
    assert(t.legal and not(ps1(t.last.pub)))
  }
  run gcIgnoresInflightCounterexampleTest = {
    val t = replay(broken("gc_ignores_inflight"), earlyGc)
    assert(t.legal and not(ps1(t.last.pub)))
  }
  run completeBeforeWritebackCounterexampleTest = {
    val t = replay(broken("complete_before_writeback"), earlyComplete)
    assert(t.legal and not(ps2Sign(t.last.sign)))
  }
  run failOpenCounterexampleTest = {
    val t = replay(broken("fail_open"), failOpen)
    assert(t.legal and not(ps2Sign(t.last.sign)))
  }
  run ackWithoutCheckCounterexampleTest = {
    val t = replay(broken("ack_without_check"), earlyAck)
    assert(t.legal and not(ps7(t.last.pub)))
  }
  run ackWithoutWithdrawalCheckCounterexampleTest = {
    val t = replay(broken("ack_without_check"), withdrawalAck)
    assert(t.legal and not(ps7(t.last.pub)))
  }
  run deferChargesBudgetCounterexampleTest = {
    val healthy = replay(TLC, chargedDefer)
    val mutant = replay(broken("defer_charges_budget"), chargedDefer)
    assert(good(healthy) and healthy.last.sign.jobs.get(1).task == "pending"
      and mutant.legal and not(ps9(mutant.last.sign)))
  }
  run deferUnfencedCounterexampleTest = {
    val healthy = replay(TLC, unfencedDefer)
    val mutant = replay(broken("defer_unfenced"), unfencedDefer)
    assert(good(healthy) and healthy.last.sign.jobs.get(1).task == "failed"
      and mutant.legal and not(ps8Sign(mutant.last.sign)) and not(ps3(mutant.last.sign)))
  }
}
