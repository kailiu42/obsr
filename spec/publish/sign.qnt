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
    files: int, signed: Set[int],
    archive: str, linked: Set[int], importedSigned: bool, finishes: int,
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
      files: 1, signed: Set(), archive: "none", linked: Set(), importedSigned: true, finishes: 0,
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

  // Import links the current inodes. A later rename in the sealed job tree
  // cannot change those links, even if the writer no longer owns the task.
  pure def ps2Sign(s: SignState): bool =
    ids.forall(j => s.jobs.get(j).importedSigned)

  pure def ps3(s: SignState): bool =
    s.lateWriteValid and s.deferFenced and ids.forall(j => {
      val row = s.jobs.get(j)
      row.finishes <= 1 and (row.task != "succeeded" or allSigned(row))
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
      } else if (e.kind == "Prepare") executor.stage == "claimed"
      else if (e.kind == "Defer") Set("claimed", "prepared", "params").contains(executor.stage)
      else if (e.kind == "SignParams") executor.stage == "prepared" and signerOk(s)
      else if (e.kind == "SignDigest" or e.kind == "BackendError")
        executor.stage == "params" and signerOk(s)
      else if (e.kind == "WriteBack") Set("digest", "badDigest").contains(executor.stage)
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
      // stays leased until Complete, Defer or Reap notices the cancellation.
      val row = s.jobs.get(e.j)
      val cancelled = row.with("status", "cancelled")
      writeSignJob(s, e.j,
        if (row.task == "pending") cancelled.with("task", "cancelled") else cancelled)
    } else if (e.kind == "Import") {
      // claim_imports + repostore importer + mark_imported. Failure archives
      // contain no binary links and do not advance the imported version.
      val row = s.jobs.get(e.j)
      val success = row.task == "succeeded"
      val linked = if (success) 1.to(row.files) else Set()
      val archived = row.with("status", "done")
        .with("archive", if (success) "success" else "failure")
        .with("linked", linked)
        .with("importedSigned", linked.subseteq(row.signed))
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
    } else if (Set("Prepare", "SignParams", "SignDigest", "BackendError",
                   "WriteBack", "Complete", "CompleteFail", "Defer", "Renew").contains(e.kind)) {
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
          // OBSR-21: temp file, fsync, rename, fsync directory. There is no PG
          // fencing at rename; an old attempt may still write a valid signature.
          val good = executor.stage == "digest"
          val late = row.status != "signing" or not(liveSignLease(row, executor))
          val files = Set(executor.file)
          val signed = if (good) row.signed.union(files) else row.signed.exclude(files)
          val written = s.with("jobs", s.jobs.set(j, row.with("signed", signed)))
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
        } else if (e.kind == "Complete" or e.kind == "CompleteFail") {
          // PgSignTaskQueue::complete: the lease and attempt must still match.
          // Settle a cancelled build's task, but never finish the build again.
          // CompleteFail abstracts a permanent error before the digest RPC.
          val outcome = if (e.kind == "Complete") "succeeded" else "failed"
          val settled = if (not(liveSignLease(row, executor))) s
                        else if (row.status != "signing")
                          writeSignJob(s, j, row.with("task", "cancelled").with("lease", 0))
                        else writeSignJob(s, j, finishSignJob(row, outcome))
          setExecutor(settled, e.i, signIdle)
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
