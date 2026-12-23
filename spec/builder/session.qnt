// SPDX-License-Identifier: GPL-2.0-or-later

module session {
  type Session = {
    digest: int,
    verified: bool,
    offset: int,
    outcome: str,
    response: str
  }

  pure val initial: Session = {
    digest: 0, verified: false, offset: 0, outcome: "open", response: "ok"
  }

  pure def start(s: Session, digest: int): Session =
    if (s.digest == digest) s.with("response", "duplicate")
    else if (s.digest != 0 and s.outcome == "open")
      s.with("outcome", "infrastructure").with("response", "reject")
    else if (s.digest != 0 or s.outcome != "open") s.with("response", "reject")
    else s.with("digest", digest).with("response", "ok")

  pure def stop(s: Session, outcome: str): Session =
    if (s.outcome != "open") s.with("response", "ignore")
    else s.with("outcome", outcome).with("response", "ok")

  pure def chunk(s: Session, at: int, bytes: int): Session =
    if (s.outcome != "open") s.with("response", "ignore")
    else if (s.digest != 0 and at == s.offset and bytes > 0 and at + bytes <= 4)
      s.with("offset", at + bytes).with("response", "ok")
    else s.with("outcome", "infrastructure").with("response", "reject")

  pure def transition(s: Session, event: str): Session =
    if (event == "reset") initial
    else if (event == "start" or event == "retry") start(s, 1)
    else if (event == "changed") start(s, 2)
    else if (event == "first") chunk(s, 0, 2)
    else if (event == "tail") chunk(s, 2, 2)
    else if (event == "gap") chunk(s, 1, 1)
    else if (event == "overrun") chunk(s, 2, 3)
    else if (event == "cancel" or event == "lease") stop(s, "canceled")
    else if (event == "disconnect") stop(s, "infrastructure")
    else if (event == "verify" and s.digest != 0 and s.offset == 4
      and not(s.verified) and s.outcome == "open")
      s.with("verified", true).with("response", "ok")
    else if (event == "finish" and s.verified and s.outcome == "open")
      s.with("outcome", "success").with("response", "ok")
    else s.with("response", "reject")

  var state: Session
  var lastEvent: str
  var pc: int

  val safety = state.offset >= 0 and state.offset <= 4
    and (state.verified implies state.offset == 4)
    and (state.outcome == "success" implies state.verified)

  // One replay includes all races rather than relying on random coverage.
  pure val replayPlan = [
    "start", "retry", "gap", "finish", "reset",
    "start", "first", "tail", "verify", "cancel", "finish", "reset",
    "start", "first", "tail", "verify", "lease", "finish", "reset",
    "start", "first", "disconnect", "tail", "finish", "reset",
    "start", "first", "tail", "verify", "finish", "lease", "reset",
    "start", "first", "overrun", "finish", "reset",
    "disconnect", "start", "finish", "reset",
    "start", "changed", "verify", "finish"
  ]

  action init = all { state' = initial, lastEvent' = "init", pc' = 0 }

  action replayStep = all {
    pc < replayPlan.length(),
    lastEvent' = replayPlan[pc],
    state' = transition(state, replayPlan[pc]),
    pc' = pc + 1
  }

  action step = {
    nondet event = Set("start", "retry", "changed", "first", "tail", "gap", "overrun",
      "verify", "cancel", "lease", "disconnect", "finish").oneOf()
    all { state' = transition(state, event), lastEvent' = event, pc' = pc }
  }
}
