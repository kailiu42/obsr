module build_jobs {
  pure val STATES = Set(
    "scheduled", "dispatched", "building", "signing",
    "finished", "done", "cancelled", "failed"
  )
  pure val INITIAL = Set("scheduled")
  // obsr_db::build::jobs::BuildJobState implements the same persisted table.
  pure val TRANSITIONS = Set(
    ("scheduled", "dispatched"), ("scheduled", "cancelled"), ("scheduled", "failed"),
    ("dispatched", "building"), ("dispatched", "scheduled"), ("dispatched", "signing"),
    ("dispatched", "finished"), ("dispatched", "cancelled"),
    ("building", "scheduled"), ("building", "signing"),
    ("building", "finished"), ("building", "cancelled"),
    ("signing", "finished"), ("signing", "cancelled"), ("signing", "scheduled"),
    ("finished", "done"), ("finished", "cancelled"), ("finished", "failed")
  )
}
