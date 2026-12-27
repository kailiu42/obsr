# SPDX-License-Identifier: GPL-2.0-only
"""Optional build progress and attributed task logs; neither is a result receipt."""

from collections import Counter
import json
import os
from pathlib import Path
import socket
import stat

from plan import SDK_TASKS, UNIT, _flavor, _identity


PROGRESS_SOCKET = Path("/obsr/sockets/progress")
MAX_PROGRESS_FRAME = 4096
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


class _Progress:
    def __init__(self, stream, tasks):
        self.stream = stream
        self.tasks = tasks
        self.total = Counter(tasks.values())
        self.completed = Counter()

    def send(self, unit):
        if self.stream is None:
            return
        frame = (json.dumps({"unit": unit, "completed": self.completed[unit],
                             "total": self.total[unit]}, separators=(",", ":")) + "\n").encode()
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


def _open_progress(runqueue, assigned):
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
    progress = _Progress(stream, tasks)
    for unit in progress.total:
        progress.send(unit)
    return progress


def install_progress(assigned):
    from bb.runqueue import RunQueueExecute

    initialize = RunQueueExecute.__init__
    complete = RunQueueExecute.task_completeoutright

    def attach(executor, queue):
        initialize(executor, queue)
        executor.obsr_progress = _open_progress(queue.rqdata, assigned)

    def observe(executor, task):
        complete(executor, task)
        if executor.obsr_progress is not None:
            executor.obsr_progress.complete(task)

    # Both supported BitBake versions route normal completions, stamp skips,
    # and final setscene skips through task_completeoutright (never failures).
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
        unit, _ = mapping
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

    def lifecycle(self, event, data):
        if data.taskid in self.tids:
            _, task = self.tids[data.taskid]
            self._append(data.taskid, f"[{task}] {_STATUS[event]}\n".encode())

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
