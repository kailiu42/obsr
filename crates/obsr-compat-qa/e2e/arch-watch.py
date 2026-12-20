#!/usr/bin/env python3
"""Observe atomic :full commits on a Linux volume, without querying either server."""

import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import select
import stat
import struct
import sys
import tempfile
import time


FULL, SOLV, MARKER = ":full", ":full.solv", ":full.gen"
IN_MODIFY = 0x002
IN_ATTRIB = 0x004
IN_MOVED_FROM = 0x040
IN_MOVED_TO = 0x080
IN_CREATE = 0x100
IN_DELETE = 0x200
IN_DELETE_SELF = 0x400
IN_MOVE_SELF = 0x800
IN_UNMOUNT = 0x2000
IN_Q_OVERFLOW = 0x4000
IN_IGNORED = 0x8000
IN_ONLYDIR = 0x01000000
IN_ISDIR = 0x40000000
# OBSR can close its already-synced writer *after* renaming it into place.
WATCH_MASK = (
    IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO |
    IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR
)
WATCH_LOST = {
    IN_Q_OVERFLOW: "inotify queue overflow",
    IN_UNMOUNT: "watched filesystem unmounted",
    IN_MOVE_SELF: "watched directory renamed",
    IN_DELETE_SELF: "watched directory deleted",
    IN_IGNORED: "inotify watch removed",
}
WATCH_LOST_MASK = sum(WATCH_LOST)
EVENT_HEADER = struct.Struct("=iIII")
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY


class WatchError(Exception):
    pass


def clock():
    return {"wall_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns()}


def events_from(data):
    # inotify gives dequeue order, not the wall or monotonic time of the rename.
    observed = clock()
    offset = 0
    while offset < len(data):
        wd, mask, cookie, length = EVENT_HEADER.unpack_from(data, offset)
        offset += EVENT_HEADER.size
        name = os.fsdecode(data[offset:offset + length].split(b"\0", 1)[0])
        offset += length
        if mask & (WATCH_LOST_MASK | IN_MOVED_FROM) or name in (FULL, SOLV, MARKER):
            yield {"wd": wd, "mask": mask, "cookie": cookie, "name": name, "observed": observed}


def commit_events(events):
    return (
        event for event in events
        if event["mask"] & WATCH_LOST_MASK or event["name"] in (FULL, SOLV, MARKER)
    )


def start_inotify(directory_fd, staging_fd, startup_step):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.inotify_init1.argtypes = (ctypes.c_int,)
    libc.inotify_init1.restype = ctypes.c_int
    libc.inotify_add_watch.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
    libc.inotify_add_watch.restype = ctypes.c_int

    def init():
        fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1")
        return fd

    fd = startup_step("initialize inotify", "queue", init)

    def add(directory, mask):
        # Watch the pinned directory, not a second resolution of the caller's path.
        wd = libc.inotify_add_watch(fd, os.fsencode(f"/proc/self/fd/{directory}"), mask)
        if wd < 0:
            raise OSError(ctypes.get_errno(), "inotify_add_watch")
        return wd

    try:
        destination = startup_step("register inotify", "target", add, directory_fd, WATCH_MASK)
        source = destination if staging_fd is None else startup_step(
            "register inotify", "staging", add, staging_fd,
            IN_MOVED_FROM | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR,
        )
    except OSError:
        os.close(fd)
        raise
    return fd, destination, source


def directory_identity(fd):
    info = os.fstat(fd)
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        for line in stream:
            if line.startswith("mnt_id:"):
                return {"dev": info.st_dev, "ino": info.st_ino, "mnt_id": int(line.split()[1])}
    raise WatchError("Linux fdinfo has no mount ID for the watched directory")


def file_signature(info):
    # Timestamps only check snapshot stability; the event count comes from inotify.
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class Snapshot:
    def __init__(self, fd):
        self.fd = fd
        info = os.fstat(fd)
        self.signature = file_signature(info)
        self.evidence = {
            "dev": info.st_dev,
            "ino": info.st_ino,
            "size": info.st_size,
            "opened": clock(),
        }
        if not stat.S_ISREG(info.st_mode):
            raise WatchError("committed file is not regular")

    def validate(self, dir_fd, name):
        path_info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if self.signature != file_signature(path_info) or (
            self.signature != file_signature(os.fstat(self.fd))
        ):
            raise WatchError(f"{name} changed while observing its committed snapshot")

    def save(self, destination):
        digest = hashlib.sha256()
        remaining = self.evidence["size"]
        with destination.open("xb") as stream:
            # The observer can be root inside the container; the host must read the artifact.
            os.fchmod(stream.fileno(), 0o644)
            self.evidence["path"] = str(destination)
            while remaining:
                chunk = os.read(self.fd, min(remaining, 1024 * 1024))
                if not chunk:
                    raise WatchError("committed solv shrank while copying it")
                stream.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
        self.evidence["sha256"] = digest.hexdigest()

    def read_marker(self):
        raw = os.read(self.fd, 20)
        if len(raw) != self.evidence["size"] or not raw.isdigit():
            raise WatchError(f":full.gen is not a decimal generation: {raw!r}")
        self.evidence["value"] = int(raw)


class Watcher:
    def __init__(self, directory, side, output, timeout, writer_identities=None):
        self.directory = Path(directory).absolute()
        self.output = Path(output).absolute()
        self.expected = (SOLV, MARKER) if side == "obsr" else (SOLV,)
        # OBS writes :full.solv.new beside the target; repostore stages in the
        # volume root's .tmp, relative to build/<repository>/<arch>.
        self.staging = self.directory.parents[2] / ".tmp" if side == "obsr" else self.directory
        self.timeout = timeout
        self.writer_identities = writer_identities
        self.mount = {}
        self.startup_at = None
        self.dir_fd = self.staging_fd = self.inotify_fd = None
        self.dest_wd = self.source_wd = None
        self.identity = self.source_identity = None
        self.last = {}
        self.current = None
        self.events = []
        self.moves = {}
        self.origins = {}
        self.trace = {}
        self.step = 0

    def close(self):
        snapshots = set(self.last.values())
        if self.current is not None:
            snapshots.update(self.current.values())
        for snapshot in snapshots:
            os.close(snapshot.fd)
        for fd in (self.inotify_fd, self.staging_fd, self.dir_fd):
            if fd is not None:
                os.close(fd)

    def startup_step(self, operation, role, action, *args, **kwargs):
        self.startup_at = {"operation": operation, "role": role}
        result = action(*args, **kwargs)
        self.startup_at = None
        return result

    def verify_mount(self, role, fd, identity, expected, mount_id):
        info = os.fstat(fd)
        readonly = bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)
        self.mount[role] = {
            **identity, "readonly": readonly, "uid": info.st_uid, "gid": info.st_gid,
            "mode": oct(stat.S_IMODE(info.st_mode)), "writer_identity": expected,
        }
        if f"{identity['dev']}:{identity['ino']}" != expected:
            raise WatchError(f"{role} device/inode differs from the writer's directory")
        if not readonly or identity["mnt_id"] != mount_id:
            raise WatchError(f"{role} is not on the read-only PVC mount")

    def verify_obsr_mount(self):
        root_expected, target_expected, staging_expected = self.writer_identities
        fd = self.startup_step(
            "open directory", "pvc", os.open, self.directory.parents[2],
            DIRECTORY_FLAGS | os.O_NOFOLLOW,
        )
        try:
            root = self.startup_step("identify directory", "pvc", directory_identity, fd)
            for role, handle, identity, expected in (
                ("pvc", fd, root, root_expected),
                ("target", self.dir_fd, self.identity, target_expected),
                ("staging", self.staging_fd, self.source_identity, staging_expected),
            ):
                self.startup_step(
                    "verify read-only mount", role, self.verify_mount,
                    role, handle, identity, expected, root["mnt_id"],
                )
        finally:
            os.close(fd)

    def prepare_report(self):
        self.output.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=self.output):
            pass

    def start(self):
        startup = self.startup_step
        flags = DIRECTORY_FLAGS | os.O_NOFOLLOW
        self.dir_fd = startup("open directory", "target", os.open, self.directory, flags)
        self.identity = startup("identify directory", "target", directory_identity, self.dir_fd)
        if self.staging != self.directory:
            self.staging_fd = startup("open directory", "staging", os.open, self.staging, flags)
            self.source_identity = startup(
                "identify directory", "staging", directory_identity, self.staging_fd
            )
        if self.writer_identities is not None:
            self.verify_obsr_mount()
        self.inotify_fd, self.dest_wd, self.source_wd = start_inotify(
            self.dir_fd, self.staging_fd, startup
        )
        startup("prepare report", "report", self.prepare_report)
        startup("read baseline", FULL, self.empty_full)
        if startup("open baseline", SOLV, self.open_snapshot, self.last, SOLV, optional=True):
            startup("save baseline", "report", self.last[SOLV].save, self.output / "baseline.solv")
        if startup("open baseline", MARKER, self.open_snapshot, self.last, MARKER, optional=True):
            startup("read baseline", MARKER, self.last[MARKER].read_marker)
        startup("read baseline", FULL, self.empty_full)
        startup("validate baseline", "target", self.validate_snapshots, self.last)
        startup("check events", "queue", self.checkpoint, self.deadline())
        return {
            "directory": self.identity, "staging_directory": self.source_identity,
            "mount": self.mount, "observer": {"uid": os.geteuid(), "gid": os.getegid()},
            "baseline": self.describe(self.last),
        }

    def empty_full(self):
        try:
            fd = os.open(FULL, DIRECTORY_FLAGS | os.O_NOFOLLOW, dir_fd=self.dir_fd)
        except FileNotFoundError:
            return
        try:
            with os.scandir(fd) as entries:
                entry = next(entries, None)
                if entry is not None:
                    raise WatchError(f"nonempty baseline :full (contains {entry.name!r})")
        finally:
            os.close(fd)

    def open_snapshot(self, snapshots, name, *, optional=False):
        try:
            fd = os.open(
                name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=self.dir_fd
            )
        except FileNotFoundError:
            if optional:
                return False
            raise
        try:
            snapshots[name] = Snapshot(fd)
        except BaseException:
            os.close(fd)
            raise
        return True

    def validate_snapshots(self, snapshots):
        for name in (SOLV, MARKER):
            if name in snapshots:
                snapshots[name].validate(self.dir_fd, name)
            else:
                try:
                    os.stat(name, dir_fd=self.dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise WatchError(f"{name} appeared without an accepted move")

    @staticmethod
    def describe(snapshots):
        return {
            label: snapshots[name].evidence if name in snapshots else None
            for label, name in (("solv", SOLV), ("marker", MARKER))
        }

    def deadline(self):
        return time.monotonic() + self.timeout

    def read_events(self):
        try:
            return list(events_from(os.read(self.inotify_fd, 64 * 1024)))
        except BlockingIOError:
            return None

    def drain_events(self, deadline):
        while True:
            batch = self.read_events()
            if batch is None:
                return
            for index, event in enumerate(batch):
                try:
                    self.accept_event(event)
                except WatchError:
                    self.events.extend(commit_events(batch[index + 1:]))
                    raise
            if time.monotonic() >= deadline:
                raise WatchError("timed out draining the inotify queue")

    def accept_event(self, event):
        mask, name = event["mask"], event["name"]
        for fatal, error in WATCH_LOST.items():
            if mask & fatal:
                self.events.append(event)
                raise WatchError(error)
        if mask & IN_MOVED_FROM and name not in (FULL, SOLV, MARKER):
            if mask == IN_MOVED_FROM and event["wd"] == self.source_wd and self.current is not None:
                self.origins[event["cookie"]] = name
            return
        self.events.append(event)
        if self.current is None:
            raise WatchError(f"out-of-window event for {name}")
        if name == FULL and mask == (IN_CREATE | IN_ISDIR):
            # A clean target can materialize the directory on its first commit.
            return
        if name not in self.expected or mask != IN_MOVED_TO or event["wd"] != self.dest_wd:
            raise WatchError(f"unexpected inotify event for {name} (mask {mask:#x})")
        # The kernel may coalesce adjacent same-name IN_MOVED_TO events even
        # when their cookies differ. Observing the source's paired move on the
        # same queue separates consecutive publications. Only the target
        # IN_MOVED_TO is counted; a move without a source cannot prove it.
        source = self.origins.pop(event["cookie"], None)
        if source is None:
            raise WatchError(f"unpaired IN_MOVED_TO for {name}")
        event["source"] = source
        if name in self.moves:
            raise WatchError(f"duplicate IN_MOVED_TO for {name}")
        if name == MARKER and SOLV not in self.moves:
            raise WatchError(":full.gen IN_MOVED_TO before :full.solv")
        self.moves[name] = event

    def check_path(self, path, expected):
        try:
            fd = os.open(path, DIRECTORY_FLAGS)
        except OSError as error:
            raise WatchError(f"watched directory unavailable: {error}") from error
        try:
            identity = directory_identity(fd)
        finally:
            os.close(fd)
        if identity != expected:
            raise WatchError(f"watched directory rebound: was {expected}, now {identity}")

    def checkpoint(self, deadline):
        self.drain_events(deadline)
        self.check_path(self.directory, self.identity)
        if self.staging_fd is not None:
            self.check_path(self.staging, self.source_identity)
        self.drain_events(deadline)

    def idle_checkpoint(self):
        deadline = self.deadline()
        self.checkpoint(deadline)
        self.validate_snapshots(self.last)
        self.checkpoint(deadline)

    def begin(self):
        if self.current is not None:
            raise WatchError("begin requires an idle watcher")
        self.events = []
        self.moves = {}
        self.origins = {}
        self.trace = {}
        self.idle_checkpoint()
        self.current = self.last.copy()
        self.step += 1
        self.trace["begin"] = clock()
        return self.report()

    def capture(self):
        if self.current is None or "capture" in self.trace:
            raise WatchError("capture requires an uncaptured window")
        self.trace["capture_requested"] = clock()
        deadline = self.deadline()
        while True:
            self.checkpoint(deadline)
            for name in self.expected:
                if name in self.moves and self.current.get(name) is self.last.get(name):
                    self.capture_snapshot(name)
            missing = [name for name in self.expected if name not in self.moves]
            if not missing:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WatchError(f"timed out waiting for IN_MOVED_TO: {', '.join(missing)}")
            # Recheck path identity as well as waiting on the queue: mounting over
            # the watched inode can leave the old watch alive without an event.
            select.select([self.inotify_fd], [], [], min(remaining, 0.1))
        self.validate_snapshots(self.current)
        self.checkpoint(deadline)
        self.trace["capture"] = clock()
        return {
            **self.report(),
            **self.current[SOLV].evidence,
            "marker": self.describe(self.current)["marker"],
        }

    def capture_snapshot(self, name):
        self.open_snapshot(self.current, name)
        current = self.current[name]
        previous = self.last.get(name)
        # The previous inode stays pinned even after rename unlinks its old name.
        if previous is not None and current.signature[:2] == previous.signature[:2]:
            raise WatchError(f"{name} did not change inode")
        if name == SOLV:
            current.save(self.output / f"step-{self.step}.solv")
            if previous is not None and current.evidence["sha256"] == previous.evidence["sha256"]:
                raise WatchError(":full.solv SHA-256 did not change")
        else:
            current.read_marker()
            if previous is not None and current.evidence["value"] <= previous.evidence["value"]:
                raise WatchError(":full.gen did not strictly increase")
        current.validate(self.dir_fd, name)

    def end(self):
        if self.current is None or "capture" not in self.trace:
            raise WatchError("end requires a captured window")
        deadline = self.deadline()
        self.checkpoint(deadline)
        self.validate_snapshots(self.current)
        self.checkpoint(deadline)
        self.trace["end"] = clock()
        report = self.report()
        for name, snapshot in self.last.items():
            if self.current.get(name) is not snapshot:
                os.close(snapshot.fd)
        self.last, self.current = self.current, None
        self.events = []
        self.trace = {}
        return report

    def abort(self):
        if self.current is None:
            raise WatchError("abort requires an active PUT window")
        self.checkpoint(self.deadline())
        for name in self.expected:
            if name in self.moves and self.current.get(name) is self.last.get(name):
                self.capture_snapshot(name)
        raise WatchError("PUT failed; observed events are diagnostic only")

    def stop(self):
        if self.current is not None:
            raise WatchError("stop requires an idle watcher")
        self.idle_checkpoint()
        return self.report()

    def report(self):
        return {"step": self.step, "trace": self.trace, "events": self.events}

    def failure(self):
        evidence = {
            **self.report(),
            "directory": self.identity,
            "previous": self.describe(self.last),
            "current": None if self.current is None else self.describe(self.current),
        }
        if self.inotify_fd is not None:
            try:
                # Save immediately queued evidence without waiting or retrying.
                self.events.extend(commit_events(self.read_events() or ()))
            except OSError as error:
                evidence["evidence_error"] = str(error)
        return evidence


def emit(ok, command, **details):
    print(json.dumps({"ok": ok, "command": command, "time": clock(), **details}), flush=True)


def observe(watcher):
    command = "startup"
    try:
        emit(True, command, **watcher.start())
        commands = {
            "begin": watcher.begin,
            "capture": watcher.capture,
            "end": watcher.end,
            "abort": watcher.abort,
            "stop": watcher.stop,
        }
        for line in sys.stdin:
            command = line.removesuffix("\n")
            if not line.endswith("\n") or command not in commands:
                raise WatchError(f"invalid command: {command!r}")
            emit(True, command, **commands[command]())
            if command == "stop":
                return 0
        command = "eof"
        raise WatchError("stdin closed before stop")
    except (OSError, ValueError, WatchError) as error:
        evidence = watcher.failure()
        message = str(error)
        if (at := watcher.startup_at) is not None:
            message = f"{at['operation']} ({at['role']}): {message}"
            evidence.update(
                startup=at, errno=getattr(error, "errno", None), mount=watcher.mount,
                observer={"uid": os.geteuid(), "gid": os.getegid()},
            )
        emit(False, command, error=message, **evidence)
        return 1
    finally:
        watcher.close()


def main(args):
    try:
        if len(args) < 2 or (len(args), args[1]) not in ((4, "upstream"), (7, "obsr")):
            raise WatchError(
                "usage: arch-watch.py DIRECTORY (upstream|obsr) OUTPUT TIMEOUT_SECONDS"
                " [PVC_DEV:INO TARGET_DEV:INO STAGING_DEV:INO (required for obsr)]"
            )
        directory, side, output, timeout, *identities = args
        timeout = float(timeout)
        if not math.isfinite(timeout) or timeout <= 0:
            raise WatchError("TIMEOUT_SECONDS must be finite and positive")
    except (ValueError, WatchError) as error:
        emit(False, "startup", error=str(error), events=[])
        return 1
    return observe(Watcher(directory, side, output, timeout, identities or None))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
