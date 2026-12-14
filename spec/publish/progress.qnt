module publish_progress_relation {
  import protocol_types.ids from "./types"
  import publishing.MAX_GEN from "./repo"
  import publish_bounds.TLC from "./publish"

  type Progress = { fuel: int, dirty: bool, owed: bool }

  // Initially each input can be imported once and withdrawn once in each
  // of two publication epochs (the extra epoch needs a whole unpublish).
  // One additional request can change policy without advancing any inputs.
  pure val actorRankRadix = ids.size() * 13 + 1
  pure val startProgress: Progress = {
    fuel: ((TLC.budget + 3 * ids.size() + 2) * MAX_GEN - 1) * 4 * actorRankRadix,
    dirty: false, owed: false
  }
  pure def validProgress(a: Progress): bool = all {
    a.fuel >= 0 and a.fuel <= startProgress.fuel,
    a.fuel > 0 or not(a.dirty or a.owed),
  }
  pure def advances(a: Progress, b: Progress): bool =
    a.fuel > 0 and b.fuel == a.fuel - 1 and validProgress(b)
}

module publish_progress {
  import publish_progress_relation.*

  var p: Progress
  action init = p' = startProgress
  action Advance = {
    nondet dirty = Set(false, true).oneOf()
    nondet owed = Set(false, true).oneOf()
    val q = { fuel: p.fuel - 1, dirty: dirty, owed: owed }
    all { advances(p, q), p' = q }
  }
  action step = any { Advance, p' = p }
  action Repair = all { p.dirty, Advance }
  action Deliver = all { p.owed, Advance }

  // Positive fuel always admits an Advance (choose both flags false).
  // Every control step is an Advance, so under a persistent obligation ANY
  // concrete witness firing discharges the corresponding abstract fairness.
  // With no control step, Tick, GC, and sign-only actions (including Defer)
  // preserve a witness. A signing disturbance spends no publication fuel.
  // For SignMeta the RPC gate is enabled on the eventual-signer suffix.
  // Deliver covers both imported inputs and pending withdrawals.
  temporal pL1 = weakFair(Repair, p) implies eventually(always(not(p.dirty)))
  temporal pL2 = weakFair(Deliver, p) implies eventually(always(not(p.owed)))
  temporal liveness = pL1 and pL2
}
