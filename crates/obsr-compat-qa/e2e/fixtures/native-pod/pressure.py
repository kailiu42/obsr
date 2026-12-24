"""Run only in a reviewed, dedicated no-ticket native Pod preflight."""

import argparse
from contextlib import ExitStack
import errno
import json
import os
import signal
import stat
import time


BLOCK = 4096
CHUNK = 1 << 20
MAX_D = 2 << 30
HOLD_SECONDS = 20
TIMEOUT_SECONDS = 105
ROLES = {"D": "/work", "I": "/input", "A": "/output"}
FILE_FLAGS = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR | os.O_DSYNC


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class Probe:
    def __init__(self):
        self.stream = os.urandom(16).hex()
        self.start = time.monotonic()
        self.deadline = self.start + TIMEOUT_SECONDS
        self.data = memoryview(os.urandom(CHUNK))

    def log(self, event, **facts):
        print(json.dumps({
            "event": event,
            "stream": self.stream,
            "timestamp_ms": time.time_ns() // 1_000_000,
            "elapsed_ms": int((time.monotonic() - self.start) * 1000),
            **facts,
        }, separators=(",", ":")), flush=True)

    def time_left(self):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "pressure probe deadline expired")
        return remaining

    def mounts(self, cleanup):
        with open("/proc/self/mountinfo", encoding="ascii") as source:
            entries = [line.split() for line in source]
        devices = {os.stat("/").st_dev}
        mounts = {}
        for role, path in ROLES.items():
            matches = [entry for entry in entries if entry[4] == path]
            require(len(matches) == 1, f"{role}: expected exactly one mount at {path}")
            entry = matches[0]
            fs_type = entry[entry.index("-") + 1]
            require(entry[3] == "/" and fs_type == "ext4",
                    f"{role}: expected a dedicated whole ext4 filesystem")
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            cleanup.callback(os.close, fd)
            device = os.fstat(fd).st_dev
            device_id = f"{os.major(device)}:{os.minor(device)}"
            require(device not in devices and device_id == entry[2],
                    f"{role}: device is not distinct or differs from mountinfo")
            devices.add(device)
            fs = os.fstatvfs(fd)
            require(fs.f_frsize == fs.f_bsize == BLOCK and fs.f_blocks > 0,
                    f"{role}: expected 4 KiB blocks")
            mode = "ro" if fs.f_flag & os.ST_RDONLY else "rw"
            if role != "I":
                require(mode == "rw", f"{role}: unexpected read-only mount")
                require(set(os.listdir(fd)) <= {"lost+found"}, f"{role}: mount is not fresh")
            if role == "D":
                require(CHUNK < fs.f_blocks * BLOCK <= MAX_D,
                        "D is outside the disposable pressure budget")
            self.log("statfs", role=role, device=device_id, mount_id=int(entry[0]),
                     fs_type=fs_type, mode=mode, block_size=fs.f_frsize,
                     blocks=fs.f_blocks, free_blocks=fs.f_bfree, available_blocks=fs.f_bavail,
                     total_inodes=fs.f_files, free_inodes=fs.f_ffree)
            mounts[role] = fd
        return mounts

    def create(self, directory, name, cleanup):
        fd = os.open(name, FILE_FLAGS, 0o600, dir_fd=directory)
        cleanup.callback(os.unlink, name, dir_fd=directory)
        cleanup.callback(os.close, fd)
        return fd

    def write(self, fd, amount):
        written = 0
        while written < amount:
            self.time_left()
            try:
                count = os.write(fd, self.data[written:amount])
            except OSError as exc:
                if exc.errno != errno.ENOSPC:
                    raise
                return written, amount - written
            require(count > 0, "write made no progress")
            written += count
        return written, None

    def allocated(self, fd, expected):
        os.fsync(fd)
        info = os.fstat(fd)
        allocated = info.st_blocks * 512
        require(stat.S_ISREG(info.st_mode) and info.st_size == expected and allocated >= expected,
                "probe did not allocate real file blocks")
        return {"size_bytes": info.st_size, "allocated_bytes": allocated, "fsync_exit": 0}

    def fill(self, mount, fd, written, event):
        capacity = os.fstatvfs(mount).f_blocks * BLOCK
        for amount in (CHUNK, BLOCK):
            while written + amount <= capacity + BLOCK:
                count, failed_size = self.write(fd, amount)
                written += count
                require(written <= capacity, "wrote beyond the declared filesystem capacity")
                if failed_size is not None:
                    if amount == BLOCK:
                        if failed_size != BLOCK:
                            continue
                        at_ms = time.time_ns() // 1_000_000
                        facts = self.allocated(fd, written)
                        self.log(event, timestamp_ms=at_ms, errno=errno.ENOSPC, write_size=failed_size,
                                 available_blocks=os.fstatvfs(mount).f_bavail,
                                 **facts)
                        return written
                    break
        raise RuntimeError("no block-sized write returned ENOSPC within the declared capacity")

    def write_marker(self, fd):
        require(self.write(fd, BLOCK) == (BLOCK, None), "marker write did not complete")
        facts = self.allocated(fd, BLOCK)
        reread = os.pread(fd, BLOCK, 0)
        require(reread == self.data[:BLOCK], "marker reread differed from the written bytes")
        return {**facts, "reread_bytes": len(reread)}

    def hold(self, d, a, filler):
        stop = time.monotonic() + HOLD_SECONDS
        sequence = 0
        while time.monotonic() < stop:
            self.time_left()
            sequence += 1
            written, failed_size = self.write(filler, BLOCK)
            full_write = {"at_ms": time.time_ns() // 1_000_000, "errno": errno.ENOSPC,
                          "write_size": BLOCK, "written_bytes": written}
            require(written == 0 and failed_size == BLOCK,
                    "full D accepted a write during the hold")
            with ExitStack() as marker:
                fd = self.create(a, "obsr-pressure-sentinel", marker)
                facts = self.write_marker(fd)
            self.log("neighbor_check", sequence=sequence,
                     available_blocks=os.fstatvfs(d).f_bavail, full_write=full_write, **facts)
            remaining = stop - time.monotonic()
            if remaining > 0:
                time.sleep(min(1, remaining, self.time_left()))
        require(sequence >= 2, "too few independent staging checks during full hold")

    def run(self):
        with open("/proc/self/status", encoding="ascii", errors="replace") as status:
            fields = dict(line.strip().split(":\t", 1) for line in status if ":\t" in line)
        require(fields.get("NoNewPrivs") == "1" and fields.get("Seccomp") == "2"
                and all(int(fields[name], 16) == 0 for name in ("CapPrm", "CapEff")),
                "probe must run with NoNewPrivs, a seccomp filter and no capabilities")
        with ExitStack() as mounts:
            device = self.mounts(mounts)
            d, a = device["D"], device["A"]
            self.log("start", write_flags="O_DSYNC", large_write_size=CHUNK,
                     small_write_size=BLOCK)
            with ExitStack() as filler:
                fd = self.create(d, "obsr-pressure-filler", filler)
                with ExitStack() as reserve:
                    saved = self.create(d, "obsr-pressure-reserve", reserve)
                    require(self.write(saved, CHUNK) == (CHUNK, None),
                            "scratch cannot hold the bounded release marker")
                    self.allocated(saved, CHUNK)
                    first = self.fill(d, fd, 0, "first_enospc")

                os.fsync(d)
                self.log("delete", round=1, released_bytes=CHUNK,
                         available_blocks=os.fstatvfs(d).f_bavail)
                with ExitStack() as replacement:
                    saved = self.create(d, "obsr-pressure-reserve", replacement)
                    facts = self.write_marker(saved)
                    self.log("rewrite", available_blocks=os.fstatvfs(d).f_bavail, **facts)
                    second = self.fill(d, fd, first, "second_enospc")
                    self.hold(d, a, fd)
            os.fsync(d)
            os.fsync(a)
            self.log("delete", round=2, released_bytes=second + BLOCK,
                     available_blocks=os.fstatvfs(d).f_bavail)
            self.log("done", size_bytes=second, available_blocks=os.fstatvfs(d).f_bavail)


def interrupted(signum, _frame):
    raise TimeoutError(f"pressure probe interrupted by signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable", action="store_true", required=True,
                        help="confirm the reviewed mounts are disposable scratch devices")
    parser.parse_args()
    probe = Probe()
    signal.signal(signal.SIGALRM, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    signal.alarm(TIMEOUT_SECONDS)
    try:
        probe.run()
    except (OSError, RuntimeError, ValueError) as exc:
        probe.log("error", error=str(exc), errno=getattr(exc, "errno", None))
        return 1
    finally:
        signal.alarm(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
