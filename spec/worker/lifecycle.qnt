module lifecycle {
  // The network and lease machines are orthogonal to the supervisor mode.
  // Session 2 represents every later connection; stale session input is
  // distinguished by provenance, not by comparing a wrapped number.
  type Slot = {
    work: str, start: str, lease: str, generation: int, ttl: int,
    // The slot index identifies the job fixture; the attempt is never
    // recycled within the bounded process, so an old tuple cannot alias.
    attempt: int, queued: bool,
  }
  type State = {
    mode: str, source: str, upgrading: bool, signalled: bool,
    link: str, session: int, token: int, timer: int,
    // Local advertised/claimable count; clearing it does not prove the
    // gateway observed the withdrawal. `withdrawn` only records a send.
    ready: int, withdrawn: bool, cap: int, kube: bool, restarted: bool,
    first: Slot, second: Slot, pulse: bool, failed: bool, violated: bool,
  }
  type Event = { kind: str, slot: int, generation: int }

  pure def at(kind: str, slot: int): Event = { kind: kind, slot: slot, generation: 0 }
  pure def act(kind: str): Event = at(kind, 1)
  pure def grant(kind: str, slot: int, generation: int): Event =
    { kind: kind, slot: slot, generation: generation }

  pure val emptySlot: Slot = {
    work: "Empty", start: "None", lease: "None", generation: 0, ttl: 0,
    attempt: 0, queued: false,
  }
  pure def initial(cap: int, kube: bool): State = {
    mode: "Accepting", source: "None", upgrading: false, signalled: false,
    link: "Handshake", session: 0, token: 3, timer: 0,
    ready: 0, withdrawn: false, cap: cap, kube: kube, restarted: false,
    first: emptySlot, second: emptySlot, pulse: false, failed: false, violated: false,
  }
  pure def indexes(s: State): Set[int] = if (s.cap == 1) Set(1) else Set(1, 2)
  pure def slot(s: State, i: int): Slot = if (i == 1) s.first else s.second
  pure def writeSlot(s: State, i: int, x: Slot): State =
    if (i == 1) s.with("first", x) else s.with("second", x)
  pure def occupied(s: State): int = indexes(s).filter(i => slot(s, i).work != "Empty").size()
  pure def running(s: State): int = indexes(s).filter(i => slot(s, i).work == "Running").size()
  pure def online(s: State): bool = s.link == "Online"
  pure def active(s: State): bool = s.mode != "Closing" and s.mode != "Exited"
  pure def liveSession(s: State): bool = active(s) and s.mode != "Preserving" and online(s) and s.token > 0
  pure def terminationCode(s: State): int = if (s.failed or s.upgrading or s.source == "Host") 1 else 0
  pure def readyCapacity(s: State): int =
    s.cap - indexes(s).filter(i => slot(s, i).work != "Empty" and slot(s, i).start != "Pending").size()
  pure def due(x: Slot): bool = Set("Held", "Awaiting").contains(x.lease) and x.ttl == 0
  pure def terminal(x: Slot): bool = Set("Finished", "Unschedulable").contains(x.work)
  pure def expectsExit(s: State): bool =
    if (s.mode == "Preserving") true
    else if (s.mode == "Discarding") running(s) == 0
    else Set("Draining", "Grace", "Reporting").contains(s.mode) and occupied(s) == 0
  pure def withdrawDue(s: State): bool = online(s) and s.source != "None" and not(s.withdrawn)
  pure def shutdownDue(s: State): bool = Set("Grace", "Reporting").contains(s.mode) and s.timer == 0

  pure def validGrant(x: Slot, g: int): bool = all {
    x.work != "Empty", x.ttl != 0, g >= x.generation, g <= 2,
    x.lease == "Held" or (x.lease == "Awaiting" and g > x.generation),
  }
  pure def legalReceipt(s: State, x: Slot, e: Event): bool = all {
    active(s), online(s), s.mode != "Preserving", e.kind == "Receipt", terminal(x), x.queued,
    x.work == "Finished" or e.generation == x.generation,
  }
  pure def legalRetire(s: State, x: Slot): bool =
    liveSession(s) and s.kube and x.lease == "Rejected" and x.work == "Unschedulable" and not(x.queued)
  pure def tickEnabled(s: State): bool =
    if (s.mode == "Closing") s.timer > 0
    else active(s) and (s.timer > 0 or (s.link != "Backoff" and s.token >= 0)
      or indexes(s).exists(i => slot(s, i).ttl > 0))

  pure def can(s: State, e: Event): bool = {
    val x = slot(s, e.slot)
    val local = active(s)
    val connected = liveSession(s)
    val present = indexes(s).contains(e.slot) and x.work != "Empty"
    val admitting = connected and s.mode == "Accepting" and indexes(s).contains(e.slot)
      and x.work == "Empty" and x.attempt < 2
    val k = e.kind
    if (k == "Stutter") true
    else if (k == "Tick") tickEnabled(s)
    else if (k == "Check") local
    else if (k == "Close") s.mode == "Closing" and s.timer == 0
    else if (k == "Eof") s.mode == "Closing"
    else if (k == "Retry") local and s.link == "Backoff"
    else if (k == "Welcome") local and s.link == "Handshake" and s.token > 0
    else if (k == "TokenExpired") local and s.link != "Backoff" and s.token <= 0
    else if (k == "Disconnect") local and s.link != "Backoff"
    else if (k == "SendFailure") connected and (withdrawDue(s) or s.mode == "Accepting"
      or indexes(s).exists(i => terminal(slot(s, i))))
    else if (k == "Heartbeat") connected and not(expectsExit(s)) and not(withdrawDue(s))
    else if (k == "Ready") connected and s.mode == "Accepting" and s.ready != readyCapacity(s)
      and not(indexes(s).exists(i => slot(s, i).start == "Scheduled" and slot(s, i).lease != "Rejected"))
    else if (k == "Withdraw") connected and withdrawDue(s)
    else if (k == "AdminDrain") connected
    else if (k == "HostDrain") local
    else if (k == "Signal") local and (not(s.signalled) or (s.mode == "Grace" and s.timer > 0))
    else if (k == "Upgrade") local and s.link != "Backoff" and not(s.upgrading)
    else if (k == "Assign") admitting
    else if (k == "SaveFailure") admitting and s.kube
    else if (k == "Started") local and present and x.work == "Running" and x.start == "Pending"
    else if (k == "ReportStart") connected and present and s.kube and x.start == "Scheduled"
      and x.lease == "Held"
    else if (k == "Finish") local and present and x.work == "Running"
    else if (k == "Unschedulable") local and present and x.work == "Running" and x.start == "Pending"
    else if (k == "Renew") connected and present and x.lease == "Held" and validGrant(x, e.generation)
    else if (k == "Resume") connected and present and x.lease == "Awaiting" and validGrant(x, e.generation)
    else if (k == "PersistLeaseFailure") connected and present and s.kube and validGrant(x, e.generation)
      and e.generation > x.generation
    else if (k == "Expire") local and present and due(x)
    else if (k == "CancelDiscard") connected and present and x.lease != "Rejected"
    else if (k == "Queue") connected and present and terminal(x) and not(x.queued)
      and x.lease != "Awaiting" and (x.work == "Finished" or x.lease == "Held")
    else if (k == "Receipt") present and legalReceipt(s, x, e)
    else if (k == "ForgetFailure") present and s.kube and
      (legalReceipt(s, x, e.with("kind", "Receipt")) or legalRetire(s, x))
    else if (k == "OldSessionReceipt") connected and present and terminal(x) and x.queued and s.session == 2
    else if (k == "OldAttemptReceipt") connected and present and terminal(x) and x.queued and x.attempt == 2
    else if (k == "OldLeaseReceipt") connected and present and x.work == "Unschedulable" and x.queued
      and x.generation == 2
    else if (k == "Retire") present and legalRetire(s, x)
    else if (k == "Recover") s.mode == "Exited" and s.kube and not(s.restarted) and occupied(s) > 0
    else false
  }

  pure def mapSlots(s: State, f: Slot => Slot): State =
    s.with("first", f(s.first)).with("second", f(s.second))
  pure def disconnectedSlot(x: Slot, kube: bool): Slot = {
    val start = if (kube and x.start == "Reported") "Scheduled" else x.start
    val lease = if (x.lease == "Held") "Awaiting" else x.lease
    x.with("queued", false).with("start", start).with("lease", lease)
  }
  pure def disconnected(s: State): State =
    mapSlots(s, x => disconnectedSlot(x, s.kube)).with("link", "Backoff").with("token", 0)
      .with("ready", 0).with("withdrawn", false)
  pure def recoveredSlot(x: Slot): Slot =
    if (x.work == "Empty") x
    else disconnectedSlot(x, true).with("lease", "Awaiting").with("ttl", -1).with("work", "Running")
  pure def fillResumeDeadline(x: Slot): Slot = {
    if (x.lease != "Awaiting") x
    else x.with("ttl", if (x.ttl == -1 or x.ttl > 2) 2 else x.ttl)
  }
  pure def decrement(n: int): int = if (n > 0) n - 1 else n
  pure def rejected(x: Slot): Slot =
    if (x.work == "Empty") x else x.with("lease", "Rejected").with("ttl", 0)
  pure def shutdown(s: State): State =
    if (s.kube) s.with("mode", "Preserving").with("ready", 0)
    else if (Set("Accepting", "Draining").contains(s.mode))
      s.with("mode", "Grace").with("timer", 2).with("ready", 0)
    else s
  pure def drain(s: State, source: str): State = {
    val p = if (s.source == "Host") s else s.with("source", source)
    if (s.mode == "Accepting") p.with("mode", "Draining").with("ready", 0) else p
  }
  pure def exited(s: State): State =
    s.with("mode", "Exited").with("link", "Closed").with("timer", 0).with("token", 0).with("ready", 0)
  pure def localTurn(s: State, bug: str): State = {
    val p =
      // Grace expiry requests Badhost shutdown of the runners; it does not
      // complete their work. Finish remains an independent runner event.
      if (s.mode == "Grace" and s.timer == 0) s.with("mode", "Reporting").with("timer", 2)
      else if (s.mode == "Reporting" and s.timer == 0)
        mapSlots(s, rejected).with("mode", "Discarding")
      else s
    val w = if (p.mode != "Preserving" and withdrawDue(p)) p.with("withdrawn", true) else p
    if (expectsExit(s) or expectsExit(w))
      if (bug == "empty_loop" and s.mode == "Draining")
        // Old loop returns to select (heartbeats online, fence/backoff offline).
        if (s.link != "Backoff" and s.token <= 0) disconnected(w)
        else w.with("pulse", not(w.pulse))
      else if (online(w) and s.mode != "Preserving")
        w.with("mode", "Closing").with("link", "Closing").with("timer", 2).with("token", 0)
      else exited(w)
    else if (w.link != "Backoff" and w.token <= 0) disconnected(w)
    else w
  }
  pure def renewSlot(x: Slot, g: int): Slot = {
    val queued = x.queued and (x.work != "Unschedulable" or x.generation == g)
    x.with("lease", "Held").with("generation", g).with("ttl", 3).with("queued", queued)
  }

  pure def effect(s: State, e: Event, bug: str): State = {
    val x = slot(s, e.slot)
    val k = e.kind
    if (k == "Check") localTurn(s, bug)
    else if (k == "Close" or k == "Eof") exited(s)
    else if (k == "Tick") {
      val p = s.with("timer", decrement(s.timer))
      if (s.mode == "Closing") p
      else mapSlots(p, y => y.with("ttl", decrement(y.ttl)))
        .with("token", if (s.link != "Backoff" and s.token >= 0) s.token - 1 else s.token)
    }
    // Re-authentication can obtain a new access token; Welcome cannot
    // extend the one obtained before sending Hello.
    else if (k == "Retry") s.with("link", "Handshake").with("token", 3)
    else if (k == "Welcome") {
      val p = mapSlots(s, fillResumeDeadline).with("link", "Online")
        .with("session", if (s.session == 0) 1 else 2)
      if (bug == "reset_mode" and s.session != 0) p.with("mode", "Accepting") else p
    }
    else if (Set("Disconnect", "TokenExpired", "SendFailure").contains(k)) disconnected(s)
    else if (k == "Ready") s.with("ready", readyCapacity(s))
    else if (k == "Withdraw") s.with("withdrawn", true)
    else if (k == "AdminDrain") drain(s, "Admin")
    else if (k == "HostDrain") drain(s, "Host")
    else if (k == "Signal") {
      if (not(s.signalled)) shutdown(s).with("signalled", true)
      else s.with("timer", 0)
    }
    else if (k == "Upgrade") shutdown(s).with("upgrading", true)
    else if (k == "Assign") writeSlot(s, e.slot, {
      work: "Running", start: if (s.kube) "Pending" else "Reported",
      lease: "Held", generation: 1, ttl: 3, attempt: x.attempt + 1, queued: false,
    })
    else if (k == "Started") writeSlot(s, e.slot, x.with("start", "Scheduled"))
    else if (k == "ReportStart") writeSlot(s, e.slot, x.with("start", "Reported"))
    else if (k == "Finish") writeSlot(s, e.slot, x.with("work", "Finished"))
    else if (k == "Unschedulable") writeSlot(s, e.slot, x.with("work", "Unschedulable"))
    else if (k == "Renew" or k == "Resume") writeSlot(s, e.slot, renewSlot(x, e.generation))
    else if (k == "Expire" or k == "CancelDiscard") writeSlot(s, e.slot, rejected(x))
    else if (k == "Queue") writeSlot(s, e.slot,
      if (bug == "clear_on_queue") emptySlot.with("attempt", x.attempt) else x.with("queued", true))
    else if (k == "Receipt" or k == "Retire") writeSlot(s, e.slot, emptySlot.with("attempt", x.attempt))
    else if (Set("ForgetFailure", "SaveFailure", "PersistLeaseFailure").contains(k))
      exited(s).with("failed", true)
    else if (k == "Recover") {
      val p = initial(s.cap, true).with("restarted", true)
      writeSlot(writeSlot(p, 1, recoveredSlot(s.first)), 2, recoveredSlot(s.second))
    }
    else s
  }

  // Edge obligations are evaluated on each taken transition, not on a
  // predicate requiring a later event to remain reachable. No fairness.
  pure def safeEdge(s: State, e: Event, p: State): bool = all {
    p.mode == "Accepting" or p.ready == 0,
    s.mode == "Accepting" or occupied(p) <= occupied(s),
    s.mode == "Accepting" or p.mode != "Accepting" or e.kind == "Recover",
    s.source != "Host" or p.source == "Host" or e.kind == "Recover",
    not(s.upgrading) or p.upgrading or e.kind == "Recover",
    not(Set("Welcome", "Retry", "Disconnect", "TokenExpired", "SendFailure").contains(e.kind))
      or (s.mode == p.mode and s.source == p.source and s.timer == p.timer),
    e.kind != "Welcome" or s.token == p.token,
    e.kind != "Ready" or p.ready == 0 or (s.mode == "Accepting" and liveSession(s)),
    e.kind != "Check" or not(expectsExit(s)) or Set("Closing", "Exited").contains(p.mode),
    e.kind != "Check" or p.mode != "Closing" or not(withdrawDue(s)) or p.withdrawn,
    indexes(s).forall(i => {
      val x = slot(s, i)
      val y = slot(p, i)
      val release = x.work != "Empty" and y.work == "Empty"
      not(release) or (i == e.slot and (legalReceipt(s, x, e)
        or (e.kind == "Retire" and legalRetire(s, x))))
    }),
  }
  pure def advance(s: State, e: Event, bug: str): State = {
    val p = effect(s, e, bug)
    p.with("violated", s.violated or not(safeEdge(s, e, p)))
  }
  pure def safetyOf(s: State): bool = all {
    not(s.violated), 0 <= s.ready, s.ready <= s.cap,
    s.mode != "Exited" or s.link == "Closed",
    s.mode != "Closing" or s.link == "Closing",
    s.source != "Host" or terminationCode(s) != 0,
    s.source != "Admin" or s.upgrading or s.failed or terminationCode(s) == 0,
    indexes(s).forall(i => {
      val x = slot(s, i)
      not(x.queued) or (terminal(x) and x.lease != "Awaiting")
    }),
  }

  // Persisted tables are the non-self edges of the two local machines.
  // The recovery edge starts a new process from a durable Kube record.
  pure val MODES = Set("accepting", "draining", "grace", "reporting", "discarding", "preserving", "closing", "exited")
  pure val MODE_INITIAL = Set("accepting")
  pure val PERSIST_FAILURE = Set("accepting", "draining", "grace", "reporting", "discarding", "preserving")
  pure val MODE_TRANSITIONS = Set(
    ("accepting", "draining"), ("accepting", "grace"), ("accepting", "preserving"),
    ("draining", "grace"), ("draining", "preserving"), ("draining", "closing"),
    ("grace", "reporting"), ("grace", "closing"), ("reporting", "discarding"),
    ("reporting", "closing"), ("discarding", "closing"),
    ("closing", "exited"), ("exited", "accepting"),
  ).union(PERSIST_FAILURE.map(m => (m, "exited")))
  pure val SLOT_STATES = Set("empty", "running", "terminal", "queued")
  pure val SLOT_INITIAL = Set("empty")
  pure val SLOT_TRANSITIONS = Set(
    ("empty", "running"), ("running", "terminal"), ("terminal", "queued"),
    ("terminal", "empty"), ("queued", "empty"), ("queued", "terminal"),
    ("terminal", "running"), ("queued", "running"),
  )
}
