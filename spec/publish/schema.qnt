module publish_schema {
  import build_jobs.* from "../common/build_jobs"
  export build_jobs.*

  // obsr_db::sign::SignTaskState
  pure val SIGN_STATES = Set("pending", "running", "succeeded", "failed", "cancelled")
  pure val SIGN_INITIAL = Set("pending")
  pure val SIGN_TRANSITIONS = Set(
    ("pending", "running"), ("pending", "cancelled"),
    ("running", "pending"), ("running", "succeeded"),
    ("running", "failed"), ("running", "cancelled")
  )

  // obsr_db::publish::PublishState
  pure val PUB_STATES = Set("publishing", "published", "failed", "unpublished")
  pure val PUB_INITIAL = Set("publishing")
  pure val PUB_TRANSITIONS = Set(
    ("publishing", "published"), ("publishing", "failed"), ("publishing", "unpublished"),
    ("published", "publishing"), ("published", "unpublished"),
    ("failed", "publishing"), ("failed", "unpublished"),
    ("unpublished", "publishing")
  )

  type TransitionTable = { machine: str, states: Set[str], initial: Set[str], transitions: Set[(str, str)] }
  // Match TransitionExport::current(); dispatch emits the shared build_jobs table.
  pure val transitionTables: List[TransitionTable] = List(
    { machine: "sign_tasks", states: SIGN_STATES, initial: SIGN_INITIAL, transitions: SIGN_TRANSITIONS },
    { machine: "published_repos", states: PUB_STATES, initial: PUB_INITIAL, transitions: PUB_TRANSITIONS }
  )
}
