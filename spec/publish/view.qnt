module signing_view {
  import publish_core.* from "./publish"
  import publish_bounds.TLC from "./publish"

  pure def terminalTask(row: SignJob): bool =
    Set("succeeded", "failed", "cancelled").contains(row.task)

  // Rebase the current fence and its owner together. Never let a stale
  // executor regain ownership when a later claim reuses a rebased number.
  pure def liveView(s: SignState): SignState = {
    val jobs = ids.mapBy(j => {
      val row = s.jobs.get(j)
      { status: row.status, task: row.task, lease: row.lease,
        attempt: if (terminalTask(row)) 0 else row.attempt - row.deferrals,
        deferrals: 0, files: row.files, signed: row.signed, staged: Map(), winner: 0,
        archive: "none", linked: Set(), linkedAttempt: 0, importedSigned: true,
        finishes: 0, reaped: 0, exhausted: false }
    })
    val executors = ids.mapBy(i => {
      val ex = s.executors.get(i)
      if (ex.job == 0) ex else {
        val row = s.jobs.get(ex.job)
        ex.with("attempt", if (ex.attempt == row.attempt and not(terminalTask(row)))
          ex.attempt - row.deferrals else -1)
      }
    })
    { jobs: jobs, executors: executors, signers: s.signers, backend: s.backend,
      taskEdges: Set(), jobEdges: Set(), lateWrite: false,
      lateWriteValid: true, deferFenced: true }
  }

  // Check even events blocked by today's fault budget: the budget itself
  // is not projected. Keep the candidate explicit for negative witnesses.
  pure def viewPreserved(s: SignState, v: SignState): bool = all {
    liveView(v) == v,
    terminal(s) == terminal(v),
    signerOk(s) == signerOk(v),
    signEvents.forall(e => {
      val a = rpc(e)
      if (canSign(s, a, TLC))
        canSign(v, a, TLC) and
          liveView(signNext(v, a, TLC)) == liveView(signNext(s, a, TLC))
      else not(canSign(v, a, TLC))
    }),
  }
}
