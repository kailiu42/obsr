# SPDX-License-Identifier: GPL-2.0-only
"""Optional build progress and attributed task logs; neither is a result receipt."""

from collections import Counter
import json
import os
from pathlib import Path
import re
import socket
import stat

from plan import SDK_TASKS, UNIT, _flavor, _identity


PROGRESS_SOCKET = Path("/obsr/sockets/progress")
MAX_PROGRESS_FRAME = 4096
_MAX_U64 = (1 << 64) - 1
_MAX_SSTATE_SUMMARY = 256
_SSTATE_SUMMARY = re.compile(
    r"Sstate summary: Wanted ([0-9]{1,20}) Local ([0-9]{1,20}) Mirrors ([0-9]{1,20})"
    r" Missed ([0-9]{1,20}) Current ([0-9]{1,20})"
    r" \((?:100|[0-9]{1,2})% match, (?:100|[0-9]{1,2})% complete\)"
)
MAX_UNIT_LOG = 1024 * 1024
MAX_LOGS = 32 * MAX_UNIT_LOG
MAX_TASK_OUTPUT = 64 * 1024


def recipe_unit(pn, variant, inherits, bpn, mc):
    base = _identity(pn, variant, inherits, bpn)
    return _flavor(base, f"mc-{mc}") if mc else base


def task_unit(base, task):
    sdk = SDK_TASKS.get(task)
    return _flavor(base, sdk) if sdk else base


def _live_tasks(runqueue, assigned):
    from bb.cache import virtualfn2realfn

    bases, owners, tasks = {}, {}, {}
    for tid in runqueue.runtaskentries:
        fn, task = tid.rsplit(":", 1)
        if fn not in bases:
            _, variant, mc = virtualfn2realfn(fn)
            cache = runqueue.dataCaches[mc]
            pn = cache.pkg_fn[fn]
            inherited = cache.inherits.get(fn) or ()
            inherits = {name for name in ("native", "nativesdk")
                        if any(path.endswith(f"/{name}.bbclass") for path in inherited)}
            if (variant not in ("", "native", "nativesdk") and
                    not variant.startswith("multilib:") and not inherits):
                # Arbitrary BBCLASSEXTEND flavors use the expanded BPN, which
                # BitBake's runqueue cache does not carry. No exact denominator.
                return {}
            bases[fn] = recipe_unit(pn, variant, inherits, None, mc)
        unit = task_unit(bases[fn], task)
        if unit in assigned:
            if owners.setdefault(unit, fn) != fn:
                return {}  # The final graph validator diagnoses the collision.
            tasks[tid] = unit
    return tasks


class _Sstate:
    def __init__(self):
        self.snapshot = None

    def observe(self, message):
        if not isinstance(message, str) or len(message) > _MAX_SSTATE_SUMMARY:
            return False
        summary = _SSTATE_SUMMARY.fullmatch(message)
        if not summary:
            return False
        wanted, local, mirrors, missed, current = map(int, summary.groups())
        hits = local + mirrors
        if hits > wanted or max(wanted, missed, current) > _MAX_U64:
            return False
        old_hits, old_queries = self.snapshot or (0, 0)
        queries = old_queries + wanted
        if queries > _MAX_U64:
            return False
        # Per-batch hits <= wanted also bounds the cumulative hits.
        self.snapshot = (old_hits + hits, queries)
        return True


class _Progress:
    def __init__(self, stream, tasks, sstate):
        self.stream = stream
        self.tasks = tasks
        self.total = Counter(tasks.values())
        self.completed = Counter()
        self.sstate = sstate

    def send(self, unit):
        if self.stream is None:
            return
        fields = {"unit": unit, "completed": self.completed[unit], "total": self.total[unit]}
        if self.sstate.snapshot is not None:
            fields["sstate_hits"], fields["sstate_queries"] = self.sstate.snapshot
        frame = (json.dumps(fields, separators=(",", ":")) + "\n").encode()
        if len(frame) > MAX_PROGRESS_FRAME:
            return
        try:
            if self.stream.send(frame) != len(frame):
                # Close rather than appending another JSON record to a partial one.
                self.close()
        except BlockingIOError:
            pass  # No queue: a slow or absent reader must not stall the cooker.
        except OSError:
            self.close()

    def complete(self, tid):
        unit = self.tasks.pop(tid, None)
        if unit is not None:
            self.completed[unit] += 1
            self.send(unit)

    def close(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None


def _open_progress(runqueue, assigned, sstate):
    try:
        stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_NONBLOCK)
    except OSError:
        return None
    try:
        stream.connect(str(PROGRESS_SOCKET))
    except OSError:
        stream.close()
        return None
    tasks = _live_tasks(runqueue, assigned)
    if not tasks:
        stream.close()
        return None
    progress = _Progress(stream, tasks, sstate)
    for unit in progress.total:
        progress.send(unit)
    return progress


def install_progress(assigned):
    import bb
    from bb.runqueue import RunQueue, RunQueueExecute

    validate = RunQueue.validate_hash
    initialize = RunQueueExecute.__init__
    complete = RunQueueExecute.task_completeoutright
    sstate = _Sstate()
    progress = None

    def observe_hash_check(queue, sq_data, d, siginfo, currentcount, summary):
        if not summary:
            return validate(queue, sq_data, d, siginfo, currentcount, summary)
        plain = bb.plain

        def observe_plain(*args):
            result = plain(*args)
            if len(args) == 1 and sstate.observe(args[0]) and progress is not None:
                progress.send(next(iter(progress.total)))
            return result

        # Both releases call OE-Core's sstate_checkhashes through validate_hash
        # in the executor initializer. Observe its bb.plain output here, not
        # forwarded copies of the log or other cooker/worker messages.
        bb.plain = observe_plain
        try:
            return validate(queue, sq_data, d, siginfo, currentcount, summary)
        finally:
            bb.plain = plain

    def attach(executor, queue):
        nonlocal progress
        if progress is not None:
            progress.close()
            progress = None
        executor.obsr_progress = None
        initialize(executor, queue)
        progress = executor.obsr_progress = _open_progress(queue.rqdata, assigned, sstate)

    def observe(executor, task):
        complete(executor, task)
        if executor.obsr_progress is not None:
            executor.obsr_progress.complete(task)

    # Both supported BitBake versions route normal completions, stamp skips,
    # and final setscene skips through task_completeoutright (never failures).
    RunQueue.validate_hash = observe_hash_check
    RunQueueExecute.__init__ = attach
    RunQueueExecute.task_completeoutright = observe


_STATUS = {
    "runQueueTaskStarted": "started",
    "runQueueTaskCompleted": "completed",
    "runQueueTaskSkipped": "skipped",
    "runQueueTaskFailed": "failed",
    "sceneQueueTaskStarted": "setscene started",
    "sceneQueueTaskCompleted": "setscene completed",
    "sceneQueueTaskFailed": "setscene failed",
}


class UnitLogs:
    def __init__(self, top, tmp, tids, assigned):
        self.directory = top / "logs"
        self.tmp = tmp
        self.tids = tids
        self.assigned = assigned
        self.sizes = Counter()
        self.total = 0

    def _append(self, tid, content):
        mapping = self.tids.get(tid)
        if mapping is None:
            return
        self._append_unit(mapping[0], content)

    def _append_unit(self, unit, content):
        if unit not in self.assigned or not UNIT.fullmatch(unit) or len(unit) > 251:
            return
        size = min(len(content), MAX_UNIT_LOG - self.sizes[unit], MAX_LOGS - self.total)
        if not size:
            return
        try:
            self.directory.mkdir(exist_ok=True)
            directory = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
                if unit not in self.sizes:
                    flags |= os.O_CREAT | os.O_EXCL
                fd = os.open(f"{unit}.log", flags, 0o600, dir_fd=directory)
                with os.fdopen(fd, "ab") as target:
                    if not stat.S_ISREG(os.fstat(target.fileno()).st_mode):
                        return
                    target.write(memoryview(content)[:size])
            finally:
                os.close(directory)
        except OSError:
            return  # Diagnostic parts must not change the build outcome.
        self.sizes[unit] += size
        self.total += size

    def check_inapplicable(self, units):
        for unit in units:
            self._append_unit(unit, b"[check] not_applicable\n")

    def lifecycle(self, event, data, *, policy_skip=False):
        if data.taskid in self.tids:
            _, task = self.tids[data.taskid]
            if policy_skip and event == "runQueueTaskStarted":
                return
            if policy_skip and event == "runQueueTaskCompleted":
                status = "skipped_by_policy"
            elif event == "runQueueTaskSkipped" and getattr(data, "reason", None) == "covered":
                status = "covered by setscene"
            else:
                status = _STATUS[event]
            self._append(data.taskid, f"[{task}] {status}\n".encode())

    def task_output(self, data):
        task = data.taskname
        tid = f"{data._fn}:{task}"
        if tid not in self.tids:
            tid = tid.removesuffix("_setscene")
        mapping = self.tids.get(tid)
        if not data.logfile or mapping is None or mapping[0] not in self.assigned:
            return
        remaining = min(MAX_TASK_OUTPUT, MAX_UNIT_LOG - self.sizes[mapping[0]],
                        MAX_LOGS - self.total)
        if not remaining:
            return
        path = Path(data.logfile)
        if not path.is_relative_to(self.tmp):
            return
        try:
            if path.resolve() != path:
                return
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    return
                content = source.read(remaining)
        except (OSError, RuntimeError):
            return
        if content:
            self._append(tid, f"[{task}] output:\n".encode() + content + b"\n")
