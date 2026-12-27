module publish_test {
  import publish_core.* from "./publish"
  import publish_bounds.* from "./publish"
  import schedules.* from "./publish"
  import publish_schema.* from "./schema"
  import signing_view.* from "./view"
  import publish_induction as induction from "./induction"

  pure def good(t: Trace): bool = t.legal and safe(t.last)
  pure val publishedOne = signedImport(1).concat(flipAt(1)).append(at("Ack", 1))
  pure val expiry = seqFor(1, ["Tick", "Tick", "Reap"])
  pure val retry = digest(1, 1).concat(expiry).append(event("Claim", 2, 1))
  pure val exhausted = retry.concat(expiry).append(at("Import", 1))
  pure val failed = signedImport(1).concat(beginAt(1)).append(at("Fail", 1))
  pure val publishedBoth = signedImport(1).concat(signedImport(2)).concat(flipAt(1)).append(at("Ack", 1))
  pure val withdrawalRace = publishedBoth.append(withdrawal(1)).concat(beginAt(1))
    .append(at("Stage", 1)).append(withdrawal(2)).concat(seqFor(1, ["Meta", "SignMeta", "Seal"]))
  pure val withdrawalAck = publishedBoth.append(withdrawal(1)).concat(flipAt(1))
    .append(withdrawal(2)).append(at("Ack", 1))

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
  run obsoleteDetachedClaimTest = {
    val claim = event("Claim", 1, 2)
    val cancel = event("CancelJob", 1, 2)
    val obsolete = at("Obsolete", 1)
    val signing = replay(TLC, [claim])
    val settled = replay(TLC, [claim, cancel, obsolete])
    val lost = replay(TLC, [claim, cancel, at("Tick", 1), at("Tick", 1), obsolete])
    val row = settled.last.sign.jobs.get(2)
    val expired = lost.last.sign.jobs.get(2)
    assert(good(signing) and not(enabledEvent(signing.last, obsolete, TLC))
      and good(settled) and row.task == "cancelled" and row.lease == 0
      and row.finishes == 0 and row.winner == 0 and row.staged == Map()
      and good(lost) and expired.task == "running" and lost.last.sign.executors.get(1) == signIdle
      and enabledEvent(lost.last, event("Reap", 1, 2), TLC))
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
    val stale = replay(TLC, withdrawalRace.append(at("Switch", 1)))
    val first = replay(TLC, withdrawalAck)
    val retry = replay(TLC, withdrawalAck.concat(flipAt(2)).append(at("Ack", 2)))
    assert(good(stale) and stale.last.pub.pgApplied == Set() and stale.last.pub.pg == 1
      and stale.last.pub.current == 1 and stale.last.pub.pending
      and good(first) and first.last.pub.pgApplied == Set(1) and first.last.pub.pending
      and first.last.pub.snapshots.get(first.last.pub.current).withdrawals == Set(1)
      and good(retry) and retry.last.pub.pgApplied == ids and not(retry.last.pub.pending)
      and retry.last.pub.snapshots.get(retry.last.pub.current).withdrawals == ids)
  }
  run winnerOutputsTest = {
    val t = replay(TLC, winningOutputs)
    val row = t.last.sign.jobs.get(2)
    assert(good(t) and row.staged == Map(1 -> Set(1), 2 -> Set(1)) and row.winner == 2
      and row.linkedAttempt == 2 and row.linked == Set(1))
  }
  run policyOnlyChangeMustRepublishTest = {
    val stale = replay(TLC, stalePolicy)
    val pending = replay(TLC, policyAck)
    val latest = replay(TLC, policyAck.concat(flipAt(2)).append(at("Ack", 2)))
    assert(good(stale) and stale.last.pub.pg == 0 and stale.last.pub.current == 0 and stale.last.pub.pending
      and good(pending) and pending.last.pub.pending and pending.last.pub.pgPolicy == 0
      and pending.last.pub.pgInputs == pending.last.pub.inputs
      and good(latest) and latest.last.pub.pgInputs == pending.last.pub.pgInputs
      and latest.last.pub.pgPolicy == 1 and latest.last.pub.current > pending.last.pub.current
      and not(latest.last.pub.pending))
  }
  run projectionRequiredForBothPolicyPathsTest = {
    val requests = [publishedOne.concat(signedImport(2)), publishedOne.append(policyChange)]
    assert(requests.foldl(true, (ok, path) => {
      val incomplete = path.concat(sealAt(2)).append(at("SwitchIncomplete", 2))
      val retry = incomplete.concat(sealAt(1)).append(at("Switch", 1))
      val failed = replay(TLC, incomplete)
      val switched = replay(TLC, retry)
      val recovered = replay(TLC, retry.concat(seqFor(1, ["CrashPub", "RestartPub", "RecoverPub"])))
      val bypassed = replay(broken("switch_without_projection"), incomplete)
      ok and good(failed) and failed.last.pub.status == "failed" and failed.last.pub.pending
        and failed.last.pub.pg == 1 and failed.last.pub.current == 1
        and not(failed.last.pub.snapshots.get(3).projected)
        and good(switched) and switched.last.pub.pg == 5 and switched.last.pub.current == 1
        and switched.last.pub.snapshots.get(5).projected
        and good(recovered) and recovered.last.pub.pg == 5 and recovered.last.pub.current == 5
        and bypassed.legal and not(ps1(bypassed.last.pub))
    }))
  }
  run withdrawnSourceLeavesNoCompanionTest = {
    val t = replay(TLC, orphanCompanion.concat(seqFor(2, ["Meta", "SignMeta", "Seal", "Switch", "Flip"])))
    val original = t.last.pub.snapshots.get(1)
    val dir = t.last.pub.snapshots.get(t.last.pub.current)
    assert(good(t) and dir.committed and dir.withdrawals == Set(2)
      and snapshotPackages(original) == Set(2) and snapshotCompanions(original) == Set(2)
      and snapshotPackages(dir) == Set() and snapshotCompanions(dir) == Set())
  }
  run feedInputBatchWithdrawalTest = {
    // Abstract one complete feed as input 1. A partial replacement closure
    // contributes no feed input: input 2 advances only the image projection.
    val advanced = publishedOne.concat(signedImport(2)).concat(sealAt(1))
      .concat(seqFor(1, ["Switch", "LockLoss"])).concat(seqFor(2, ["Acquire", "RecoverPub"]))
    val withdraw = advanced.append(withdrawal(1))
      .concat(seqFor(2, ["Begin", "Stage", "Meta", "SignMeta", "Seal", "Switch", "Flip", "Ack"]))
    val images = replay(TLC, advanced)
    val removed = replay(TLC, withdraw)
    val delayed = replay(TLC, withdraw.append(at("Flip", 1)))
    val unfenced = replay(broken("flip_unlocked"), withdraw.append(at("Flip", 1)))
    val prior = images.last.pub
    val latest = removed.last.pub
    val oldDir = prior.snapshots.get(prior.current)
    val newDir = latest.snapshots.get(latest.current)
    assert(good(images) and prior.current > 1 and prior.current == prior.pg
      and snapshotPackages(prior.snapshots.get(1)) == Set(1)
      and snapshotPackages(oldDir) == ids
      and good(removed) and latest.current > prior.current and latest.current == latest.pg
      and snapshotPackages(newDir) == Set(2) and newDir.owner == 2
      and latest.pgApplied == Set(1) and not(latest.pending)
      and good(delayed) and delayed.last.pub.current == latest.current
      and unfenced.legal and not(ps6(unfenced.last.pub)))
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

  pure def swappedPublishers(s: PubState): PubState = {
    def swap(i) = induction::otherReplica(i)
    { ...s, actors: ids.mapBy(i => s.actors.get(swap(i))),
      lock: swap(s.lock), beginOwner: swap(s.beginOwner),
      snapshots: s.snapshots.keys().mapBy(g => {
        val dir = s.snapshots.get(g)
        dir.with("owner", swap(dir.owner))
      }),
    }
  }

  pure def replicaCase(t: Trace): bool = {
    val s = t.last.pub
    val f = t.last.faults
    val r = swappedPublishers(s)
    val rep = induction::representative(s)
    all {
      good(t), safePub(r), induction::shape(s), induction::shape(r),
      rep == induction::representative(r), rep == induction::representative(rep),
      induction::rankState(s, f) == induction::rankState(r, f),
      induction::witnessEvents(s).map(e => induction::swapEvent(e)) == induction::witnessEvents(r),
      induction::isFenced(s, f) == induction::isFenced(r, f),
      induction::isInterruptedFlip(s) == induction::isInterruptedFlip(r),
      induction::events(s).map(e => induction::swapEvent(e)) == induction::events(r),
      induction::events(s).forall(e => {
        val other = induction::swapEvent(e)
        val enabledHere = canPub(s, e, TLC)
        enabledHere == canPub(r, other, TLC) and
          (if (enabledHere and allowed(f, e.kind, TLC)) {
            val q = pubNext(s, e, TLC)
            val u = pubNext(r, other, TLC)
            val h = spend(f, e.kind)
            all {
              swappedPublishers(q) == u,
              safePub(q) == safePub(u), induction::shape(q) == induction::shape(u),
              induction::refines(s, f, e, q, h) == induction::refines(r, f, other, u, h),
              induction::representative(q) == induction::representative(u),
            }
          } else true)
      }),
    }
  }

  run publisherReplicaSymmetryTest = {
    val stale = replay(TLC, sealedOne.append(at("LockLoss", 1)).concat(beginAt(2)).append(at("Tick", 1)))
    val staleSwitch = at("Switch", 1)
    val gc = event("GC", 2, 1)
    val interrupted = replay(TLC, switchedOne.concat(seqFor(1, ["LockLoss", "CrashPub"])))
    val fenced = replay(TLC, switchedOne.concat(seqFor(1, ["LockLoss", "CrashPub"])).append(at("CrashPub", 2)))
    val policy = replay(TLC, sealedOne.append(policyChange))
    val withdrawal = replay(TLC, withdrawalRace)
    val companion = replay(TLC, orphanCompanion)
    val one = replay(TLC, signedImport(1).concat(flipAt(1)))
    val two = replay(TLC, signedImport(2).concat(flipAt(1)))
    assert(all {
      [stale, interrupted, fenced, policy, withdrawal, companion, one, two]
        .foldl(true, (ok, t) => ok and replicaCase(t)),
      canPub(stale.last.pub, staleSwitch, TLC),
      pubNext(stale.last.pub, staleSwitch, TLC).pg == 0,
      canPub(stale.last.pub, gc, TLC),
      not(pubNext(stale.last.pub, gc, TLC).snapshots.keys().contains(1)),
      induction::isInterruptedFlip(interrupted.last.pub),
      induction::isFenced(fenced.last.pub, fenced.last.faults),
      induction::representative(one.last.pub) != induction::representative(two.last.pub),
    })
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
    assert(t.legal and not(ps5(t.last.pub)))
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
  run uncommittedOutputsCounterexampleTest = {
    val t = replay(broken("import_uncommitted_outputs"), winningOutputs)
    assert(t.legal and not(ps2Sign(t.last.sign)))
  }
  run stalePolicyCounterexampleTest = {
    val t = replay(broken("switch_old_policy"), stalePolicy)
    assert(t.legal and not(ps4(t.last.pub)))
  }
  run ackIgnoresPolicyCounterexampleTest = {
    val t = replay(broken("ack_ignores_policy"), policyAck)
    assert(t.legal and not(ps7(t.last.pub)))
  }
  run orphanCompanionCounterexampleTest = {
    val t = replay(broken("withdraw_keeps_companion"), orphanCompanion)
    assert(t.legal and not(ps2Pub(t.last.pub)))
  }
}
