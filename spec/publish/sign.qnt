module signing {
  import protocol_types.* from "./types"
  import publish_schema.* from "./schema"
  import time.decay from "../common/time"

  pure val signAttempts = 2
  pure val signLeaseTicks = 2

  // Each job starts at one fixed build attempt with a sealed tree. The sign-task
  // attempt is a separate, monotonically increasing fencing token. Reaps are
  // tracked independently of the retry counter to check budget exhaustion.
  type SignJob = {
    status: str, task: str, attempt: int, deferrals: int, lease: int,
    files: int, signed: Set[int], staged: int -> Set[int], winner: int,
    archive: str, linked: Set[int], linkedAttempt: int, importedSigned: bool, finishes: int,
    reaped: int, exhausted: bool
  }
  type SignExecutor = { stage: str, job: int, attempt: int, file: int }
  type SignState = {
    jobs: int -> SignJob, executors: int -> SignExecutor,
    signers: Set[int], backend: bool,
    taskEdges: Set[(str, str)], jobEdges: Set[(str, str)],
    lateWrite: bool, lateWriteValid: bool, deferFenced: bool
  }

  pure val signIdle: SignExecutor = { stage: "idle", job: 0, attempt: 0, file: 0 }
  pure val signInit: SignState = {
    jobs: ids.mapBy(_ => {
      status: "signing", task: "pending", attempt: 0, deferrals: 0, lease: 0,
      files: 1, signed: Set(), staged: Map(), winner: 0,
      archive: "none", linked: Set(), linkedAttempt: 0, importedSigned: true, finishes: 0,
      reaped: 0, exhausted: false
    }),
    executors: ids.mapBy(_ => signIdle),
    signers: ids, backend: true,
    taskEdges: Set(), jobEdges: Set(), lateWrite: false, lateWriteValid: true, deferFenced: true
  }

  pure def signerOk(s: SignState): bool = s.backend and s.signers != Set()
  pure def imported(s: SignState): int =
    ids.filter(j => s.jobs.get(j).archive == "success").size()

  pure def terminal(s: SignState): bool =
    ids.forall(j => Set("succeeded", "failed", "cancelled").contains(s.jobs.get(j).task))

  pure def allSigned(row: SignJob): bool = 1.to(row.files).subseteq(row.signed)
  // Job 1 exercises in-place RPM signing; job 2 produces detached companions.
  pure def hasCompanions(j: int): bool = j == 2
  pure def attemptOutputs(row: SignJob, n: int): Set[int] =
    if (row.staged.keys().contains(n)) row.staged.get(n) else Set()

  // Imported outputs record the actual supplying attempt, not just the number
  // of signed files. A stale attempt can leave an equally complete directory.
  pure def ps2Sign(s: SignState): bool =
    ids.forall(j => {
      val row = s.jobs.get(j)
      if (row.archive == "success") all {
        row.importedSigned,
        row.linked == 1.to(row.files),
        if (hasCompanions(j)) row.linkedAttempt == row.winner and row.winner > 0
        else row.linkedAttempt == 0,
      } else row.linked == Set() and row.linkedAttempt == 0
    })

  pure def ps3(s: SignState): bool =
    s.lateWriteValid and s.deferFenced and ids.forall(j => {
      val row = s.jobs.get(j)
      row.finishes <= 1 and
        (if (row.task != "succeeded") row.winner == 0
         else if (hasCompanions(j)) row.winner == row.attempt and
           attemptOutputs(row, row.winner) == 1.to(row.files)
         else row.winner == 0 and allSigned(row))
    })

  pure def signEdges(s: SignState): Set[(str, str)] = s.taskEdges

  pure def ps8Sign(s: SignState): bool =
    SIGN_INITIAL.contains("pending") and STATES.contains("signing") and
      s.taskEdges.subseteq(SIGN_TRANSITIONS) and s.jobEdges.subseteq(TRANSITIONS)

  pure def ps9(s: SignState): bool =
    ids.forall(j => {
      val row = s.jobs.get(j)
      not(row.exhausted) or row.reaped == signAttempts
    })

  pure def setExecutor(s: SignState, i: int, executor: SignExecutor): SignState =
    s.with("executors", s.executors.set(i, executor))

  pure def writeSignJob(s: SignState, j: int, row: SignJob): SignState = {
    val old = s.jobs.get(j)
    s.with("jobs", s.jobs.set(j, row))
      .with("taskEdges", if (old.task != row.task) s.taskEdges.union(Set((old.task, row.task)))
                         else s.taskEdges)
      .with("jobEdges", if (old.status != row.status) s.jobEdges.union(Set((old.status, row.status)))
                        else s.jobEdges)
  }

  pure def liveSignLease(row: SignJob, executor: SignExecutor): bool =
    row.task == "running" and row.attempt == executor.attempt and row.lease > 0

  pure def advanceRpm(executor: SignExecutor, row: SignJob): SignExecutor =
    if (executor.file == row.files) executor.with("stage", "ready").with("file", 0)
    else executor.with("stage", "claimed").with("file", executor.file + 1)

  pure def finishSignJob(row: SignJob, task: str): SignJob =
    row.with("status", "finished").with("task", task)
      .with("lease", 0).with("finishes", row.finishes + 1)

  // PgSignTaskQueue::complete fences settlement by lease and attempt.
  // Settle a cancelled build's task, but never finish the build again.
  pure def settleClaim(s: SignState, i: int, outcome: str): SignState = {
    val executor = s.executors.get(i)
    val j = executor.job
    val row = s.jobs.get(j)
    val settled = if (not(liveSignLease(row, executor))) s
                  else if (row.status != "signing")
                    writeSignJob(s, j, row.with("task", "cancelled").with("lease", 0))
                  else {
                    val committed = if (outcome == "succeeded" and hasCompanions(j))
                      row.with("winner", executor.attempt)
                      else row
                    writeSignJob(s, j, finishSignJob(committed, outcome))
                  }
    setExecutor(settled, i, signIdle)
  }

  pure def canSign(s: SignState, e: Event, c: Config): bool = {
    if (e.kind == "Tick") ids.exists(j => s.jobs.get(j).lease > 0)
    else if (e.kind == "BackendUp") not(s.backend)
    else if (e.kind == "SignerDown") ids.contains(e.i) and s.signers.contains(e.i)
    else if (e.kind == "SignerUp") ids.contains(e.i) and not(s.signers.contains(e.i))
    else if (Set("Reap", "CancelJob", "Import").contains(e.kind)) {
      if (not(ids.contains(e.j))) false
      else {
        val row = s.jobs.get(e.j)
        if (e.kind == "Reap") row.task == "running" and row.lease == 0
        else if (e.kind == "CancelJob") Set("signing", "finished").contains(row.status)
        else row.status == "finished"
      }
    } else if (ids.contains(e.i)) {
      val executor = s.executors.get(e.i)
      if (e.kind == "Claim") {
        if (executor.stage != "idle" or not(ids.contains(e.j))) false
        else {
          val row = s.jobs.get(e.j)
          row.status == "signing" and row.task == "pending" and
            row.attempt - row.deferrals < signAttempts
        }
      } else if (e.kind == "Renew") {
        if (executor.job == 0) false
        else {
          val row = s.jobs.get(executor.job)
          not(liveSignLease(row, executor)) or row.lease < signLeaseTicks
        }
      } else if (e.kind == "Prepare") executor.stage == "claimed" and not(hasCompanions(executor.job))
      // process handles Ok(None) from sign_files by calling steps::fail.
      else if (e.kind == "Obsolete")
        executor.stage == "claimed" and s.jobs.get(executor.job).status != "signing"
      else if (e.kind == "Defer") Set("claimed", "prepared", "params").contains(executor.stage)
      else if (e.kind == "SignParams") executor.stage == "prepared" and signerOk(s)
      else if (e.kind == "SignDigest" or e.kind == "BackendError")
        executor.stage == "params" and signerOk(s)
      else if (e.kind == "WriteBack")
        if (hasCompanions(executor.job))
          executor.stage == "claimed" and signerOk(s) and s.jobs.get(executor.job).status == "signing"
        else Set("digest", "badDigest").contains(executor.stage)
      else if (e.kind == "Complete") {
        executor.stage == "ready" or
          (executor.stage == "digest" and c.bugs.contains("complete_before_writeback"))
      } else if (e.kind == "CompleteFail") Set("claimed", "prepared").contains(executor.stage)
      else if (e.kind == "SignCrash") executor.stage != "down"
      else if (e.kind == "SignRestart") executor.stage == "down"
      else if (e.kind == "SignRecover") executor.stage == "recovering"
      else false
    } else false
  }

  pure def signNext(s: SignState, e: Event, c: Config): SignState = {
    if (e.kind == "Tick") {
      // Countdown zero models testing::expire_sign_task_lease.
      s.with("jobs", ids.mapBy(j => {
        val row = s.jobs.get(j)
        row.with("lease", decay(row.lease))
      }))
    } else if (e.kind == "SignerDown") s.with("signers", s.signers.exclude(Set(e.i)))
    else if (e.kind == "SignerUp") s.with("signers", s.signers.union(Set(e.i)))
    else if (e.kind == "BackendUp") s.with("backend", true)
    else if (e.kind == "Claim") {
      // PgSignTaskQueue::claim: SKIP LOCKED and issue a fresh attempt.
      val row = s.jobs.get(e.j)
      val claimed = row.with("task", "running").with("attempt", row.attempt + 1)
        .with("lease", signLeaseTicks).with("files", if (c.multi and e.j == 1) 2 else 1)
      setExecutor(writeSignJob(s, e.j, claimed), e.i,
        { stage: "claimed", job: e.j, attempt: claimed.attempt, file: 1 })
    } else if (e.kind == "Reap") {
      // PgSignTaskQueue::requeue_expired: a cancelled job never gets a new attempt.
      val row = s.jobs.get(e.j)
      val settled = if (row.status != "signing") row.with("task", "cancelled")
                    else if (row.attempt - row.deferrals >= signAttempts)
                      finishSignJob(row, "failed").with("exhausted", true)
                    else row.with("task", "pending")
      writeSignJob(s, e.j, settled.with("reaped", row.reaped + 1))
    } else if (e.kind == "CancelJob") {
      // PgBuildJobs::cancel cancels pending tasks atomically; a running task
      // stays leased until settlement, Defer or Reap notices the cancellation.
      val row = s.jobs.get(e.j)
      val cancelled = row.with("status", "cancelled")
      writeSignJob(s, e.j,
        if (row.task == "pending") cancelled.with("task", "cancelled") else cancelled)
    } else if (e.kind == "Import") {
      // claim_imports + repostore importer + mark_imported. Failure archives
      // contain no binary links and do not advance the imported version.
      val row = s.jobs.get(e.j)
      val success = row.task == "succeeded"
      val sourceAttempt = if (success and hasCompanions(e.j)) {
        if (c.bugs.contains("import_uncommitted_outputs"))
          row.staged.keys().fold(row.winner, (n, other) => if (other < n) other else n)
        else row.winner
      } else 0
      val linked = if (not(success)) Set()
        else if (hasCompanions(e.j)) attemptOutputs(row, sourceAttempt)
        else 1.to(row.files)
      val archived = row.with("status", "done")
        .with("archive", if (success) "success" else "failure")
        .with("linked", linked)
        .with("linkedAttempt", sourceAttempt)
        .with("importedSigned", hasCompanions(e.j) or linked.subseteq(row.signed))
      writeSignJob(s, e.j, archived)
    } else if (e.kind == "SignCrash") {
      // The executor loses the token and scratch state; PG and renames survive.
      setExecutor(s, e.i, signIdle.with("stage", "down"))
    } else if (e.kind == "SignRestart") {
      setExecutor(s, e.i, signIdle.with("stage", "recovering"))
    } else if (e.kind == "SignRecover") {
      // OBSR-21 recover removes only this instance's temporary files.
      // It cannot revive the old claim or roll back a finished WriteBack.
      setExecutor(s, e.i, signIdle)
    } else if (e.kind == "Complete") settleClaim(s, e.i, "succeeded")
    // CompleteFail models a permanent error, unlike the deterministic Obsolete.
    else if (e.kind == "CompleteFail" or e.kind == "Obsolete") settleClaim(s, e.i, "failed")
    else if (Set("Prepare", "SignParams", "SignDigest", "BackendError",
                 "WriteBack", "Defer", "Renew").contains(e.kind)) {
      val executor = s.executors.get(e.i)
      val j = executor.job
      if (e.kind == "SignParams") {
        // SignService round 1: timestamp, key id and hashed subpackets.
        setExecutor(s, e.i, executor.with("stage", "params"))
      } else if (e.kind == "SignDigest") {
        // SignService round 2: private-key operation.
        setExecutor(s, e.i, executor.with("stage", "digest"))
      } else if (e.kind == "BackendError") {
        // An unexpected backend error (Internal) leaves the lease for Reap.
        val afterError = if (c.bugs.contains("fail_open")) executor.with("stage", "badDigest")
                         else signIdle
        setExecutor(s.with("backend", false), e.i, afterError)
      } else {
        val row = s.jobs.get(j)
        if (e.kind == "Prepare") {
          // OBSR-21: skip already valid RPMs; otherwise read header and digest.
          val prepared = if (row.signed.contains(executor.file)) advanceRpm(executor, row)
                         else executor.with("stage", "prepared")
          setExecutor(s, e.i, prepared)
        } else if (e.kind == "WriteBack") {
          // The detached helper streams, verifies and installs the batch in
          // this attempt's directory. No lease CAS has happened yet.
          val detached = hasCompanions(j)
          val good = detached or executor.stage == "digest"
          val late = row.status != "signing" or not(liveSignLease(row, executor))
          val files = Set(executor.file)
          val signed = if (good) row.signed.union(files) else row.signed.exclude(files)
          val disk = if (detached)
            row.with("staged", row.staged.put(executor.attempt, 1.to(row.files)))
            else row.with("signed", signed)
          val written = s.with("jobs", s.jobs.set(j, disk))
            .with("lateWrite", s.lateWrite or late)
            .with("lateWriteValid", s.lateWriteValid and (not(late) or good))
          setExecutor(written, e.i, advanceRpm(executor, row))
        } else if (e.kind == "Defer") {
          // Unavailability and orderly shutdown share the same fenced write.
          val live = liveSignLease(row, executor)
          val settled = if (not(live) and not(c.bugs.contains("defer_unfenced"))) s
                        else if (row.status != "signing")
                          writeSignJob(s, j, row.with("task", "cancelled").with("lease", 0))
                        else {
                          val count = if (c.bugs.contains("defer_charges_budget")) row.deferrals
                                      else row.deferrals + 1
                          writeSignJob(s, j, row.with("task", "pending")
                            .with("lease", 0).with("deferrals", count))
                        }
          setExecutor(settled.with("deferFenced",
            s.deferFenced and (live or settled.jobs.get(j) == row)), e.i, signIdle)
        } else {
          // PgSignTaskQueue::renew may fail after expiry or reassignment.
          if (liveSignLease(row, executor))
            s.with("jobs", s.jobs.set(j, row.with("lease", signLeaseTicks)))
          else setExecutor(s, e.i, signIdle)
        }
      }
    } else s
  }
}
