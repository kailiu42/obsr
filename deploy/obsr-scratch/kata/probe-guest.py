"""Run only as the pinned no-ticket Kata preflight entry point."""

import errno
import os
from pathlib import Path
import resource
import struct
import subprocess
import time


GIB = 1 << 30
BLOCK = 4096
CHUNK = bytes(1 << 20)
D, I, A = map(Path, ("/work", "/input", "/output"))
USER_XATTR = "user.obsr_preflight"
CAP_XATTR = "security.capability"
# VFS revision 2, CAP_CHOWN in permitted, nothing inheritable or effective.
CAP_FIXTURE = struct.pack("<5I", 0x02000000, 1, 0, 0, 0)
FIXTURE = Path("/opt/obsr-preflight/filecap-fixture")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def marker(label, **facts):
    print("OBSR_KATA_" + label, *(f"{key}={value}" for key, value in facts.items()), flush=True)


def verify_filecap(path):
    require(os.getxattr(path, CAP_XATTR) == CAP_FIXTURE, "file-cap fixture metadata differs")
    result = subprocess.run(["getcap", "-n", str(path)], check=True, capture_output=True, text=True)
    require(result.stdout.strip() == f"{path} cap_chown=p", "unexpected decoded file capability")


def create_file(path, data, xattr=None, capability=None):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_DSYNC, 0o600)
    try:
        require(os.write(fd, data) == len(data), f"short sentinel write: {path}")
        if xattr is not None:
            os.setxattr(fd, USER_XATTR, xattr, os.XATTR_CREATE)
        if capability is not None:
            os.setxattr(fd, CAP_XATTR, capability, os.XATTR_CREATE)
        os.fsync(fd)
    finally:
        os.close(fd)


def fill(path, grant):
    free = os.statvfs(path.parent).f_bavail * BLOCK
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_DSYNC, 0o600)
    try:
        written = 0
        for unit in (memoryview(CHUNK), memoryview(CHUNK)[:BLOCK]):
            while True:
                try:
                    count = os.write(fd, unit)
                except OSError as error:
                    if error.errno != errno.ENOSPC:
                        raise
                    break
                require(0 < count <= len(unit) and count % BLOCK == 0,
                        "unexpected short or unaligned synchronous write")
                written += count
                require(written <= grant, "writes exceeded advertised grant")
        os.fsync(fd)
        info = os.fstat(fd)
        require(info.st_size == written > 0 and info.st_blocks * 512 >= written,
                "synchronous zero-filled file was sparse or the wrong size")
        require(0 <= free - written <= 4 * len(CHUNK), "premature ENOSPC")
        require(os.fstatvfs(fd).f_bavail == 0, "ENOSPC did not exhaust free blocks")
        require(os.pread(fd, BLOCK, 0) == CHUNK[:BLOCK] and
                os.pread(fd, BLOCK, written - BLOCK) == CHUNK[:BLOCK],
                "zero-filled data did not read back")
        return written
    finally:
        os.close(fd)


def main():
    flags = dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines()
                 if ":\t" in line)
    caps = (1 << 0) | (1 << 31)  # CAP_CHOWN and CAP_SETFCAP
    require(flags["NoNewPrivs"] == "1" and flags["Seccomp"] == "2" and
            int(flags["CapPrm"], 16) == caps and resource.getrlimit(resource.RLIMIT_NOFILE)[0] == 1024,
            "unexpected preflight capabilities, NNP, seccomp or soft nofile")
    verify_filecap(FIXTURE)
    require(len({mount.stat().st_dev for mount in (D, I, A)}) == 3,
            "scratch role mounts do not have distinct filesystems")
    layouts = [os.statvfs(mount) for mount in (D, I, A)]
    grant = layouts[0].f_blocks * BLOCK
    require(grant in (GIB, 2 * GIB), "unexpected D grant")
    for role, layout, read_only in zip(("D", "I", "A"), layouts, (False, True, False)):
        require(layout.f_frsize == layout.f_bsize == BLOCK and
                layout.f_blocks * BLOCK == grant and layout.f_favail > 0 and
                layout.f_bfree == layout.f_bavail and
                bool(layout.f_flag & os.ST_RDONLY) == read_only, "role geometry or mode differs")
        marker("GEOMETRY", role=role, blocks=layout.f_blocks, free=layout.f_bavail,
               inodes=layout.f_files)
    try:
        create_file(I / "obsr-ro", b"unexpected")
    except OSError as error:
        if error.errno != errno.EROFS:
            raise
    else:
        raise RuntimeError("I allowed a write")

    token = os.urandom(16)
    work = D / "obsr-xattrs"
    neighbor = A / "obsr-neighbor"
    pressure = D / "obsr-fill"
    create_file(work, FIXTURE.read_bytes(), token, CAP_FIXTURE)
    create_file(neighbor, token)
    empty_work = os.statvfs(D).f_bavail
    marker("START", grant=grant, token=token.hex())
    for round_number in (1, 2):
        written = fill(pressure, grant)
        require(neighbor.read_bytes() == token, "D fill corrupted the A sentinel")
        # Prove A still has working allocation, not just readable cached data.
        create_file(A / f"obsr-neighbor-{round_number}", CHUNK)
        require(os.statvfs(I).f_bavail == layouts[1].f_bavail, "I free blocks changed")
        require(work.read_bytes() == FIXTURE.read_bytes() and
                os.getxattr(work, USER_XATTR) == token, "scratch data or xattrs changed")
        verify_filecap(work)
        marker("FULL", grant=grant, round=round_number, bytes=written)
        if round_number == 2:
            marker("READY", grant=grant, token=token.hex())
            # Let the controller witness both independent Pods still full and
            # doing new I/O on their neighbor volumes, without exec or signals.
            for sample in range(25):
                require(os.statvfs(D).f_bavail == 0, "D unexpectedly regained free blocks")
                path = A / "obsr-progress"
                create_file(path, token)
                path.unlink()
                marker("NEIGHBOR", sample=sample)
                time.sleep(1)
        pressure.unlink()
        require(os.statvfs(D).f_bavail == empty_work, "deletion did not return D blocks")
    marker("DONE", grant=grant)


if __name__ == "__main__":
    main()
