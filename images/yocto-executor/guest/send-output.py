# SPDX-License-Identifier: GPL-2.0-only
"""Stream build outputs from the guest job disk without following links."""

from contextlib import contextmanager
import errno
import os
import select
import socket
import stat
import struct
import sys


WORK = "/obsr/work"
FRAME = struct.Struct("!IQ")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
MAX_DEPTH = 17  # Includes the output root and file, as on the receiver.
MAX_RESULT_BYTES = 8 * 1024 * 1024
SWEEP_SECONDS = 5
SOCKET_TIMEOUT = 30
UNAVAILABLE = {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EACCES}


@contextmanager
def opened(path, flags, parent=None):
    try:
        fd = os.open(path, flags, dir_fd=parent)
    except OSError as error:
        if parent is None or error.errno not in UNAVAILABLE:
            raise
        yield None  # The runner may replace or remove its files concurrently.
        return
    try:
        yield fd
    finally:
        os.close(fd)


def sstate_file(path, name):
    # Both supported OE releases publish their completed archive and siginfo
    # atomically. Walk only the final hash buckets (with optional arch prefix),
    # not the temporary locations used to generate them.
    if len(path) not in (3, 4):
        return False
    buckets = path[-2:]
    return (all(len(part) == 2 and all(c in "0123456789abcdef" for c in part)
                for part in buckets)
            and name.startswith("sstate:")
            and name.endswith((".tar.zst", ".tar.zst.siginfo")))


def log_file(_path, name):
    return name.endswith(".log")


def artifact_file(_path, _name):
    return True


class Output:
    def __init__(self, stream, work):
        self.stream = stream
        self.work = work
        self.device = os.fstat(work).st_dev
        self.sent = set()
        self.buffer = memoryview(bytearray(1024 * 1024))

    def file(self, directory, path, name):
        encoded = path.encode("utf-8")
        if len(encoded) > 4095 or encoded in self.sent:
            return
        # Classify via O_PATH, then reopen that exact inode. Even a raced
        # symlink, mount, FIFO or device must not become a data source.
        with opened(name, os.O_PATH | os.O_NOFOLLOW, directory) as entry:
            if entry is None:
                return
            metadata = os.fstat(entry)
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                    or metadata.st_dev != self.device):
                return
            try:
                source = open(f"/proc/self/fd/{entry}", "rb", buffering=0)
            except PermissionError:
                return
            with source:
                metadata = os.fstat(source.fileno())
                if metadata.st_nlink != 1:
                    return
                if path == "result.json" and metadata.st_size > MAX_RESULT_BYTES:
                    raise ValueError("result.json exceeds 8 MiB")
                remaining = metadata.st_size
                self.stream.sendall(FRAME.pack(len(encoded), remaining) + encoded)
                while remaining:
                    count = source.readinto(self.buffer[:min(remaining, len(self.buffer))])
                    if not count:
                        raise OSError(f"{path} truncated during transfer")
                    self.stream.sendall(self.buffer[:count])
                    remaining -= count
        self.sent.add(encoded)

    def tree(self, parent, name, path, match, depth):
        with opened(name, DIR_FLAGS, parent) as directory:
            if directory is None or os.fstat(directory).st_dev != self.device:
                return
            with os.scandir(directory) as entries:
                for entry in entries:
                    name = entry.name
                    if any(c == "\\" or ord(c) < 32 or 127 <= ord(c) < 160 for c in name):
                        continue
                    try:
                        if len(name.encode("utf-8")) > 255:
                            continue
                    except UnicodeEncodeError:
                        continue
                    if match(path, name) and entry.is_file(follow_symlinks=False):
                        self.file(directory, "/".join((*path, name)), name)
                    elif depth > 2 and entry.is_dir(follow_symlinks=False):
                        self.tree(directory, name, (*path, name), match, depth - 1)

    def sstate(self):
        self.tree(self.work, "sstate-cache", ("sstate-cache",), sstate_file, 5)

    def finish(self, status):
        self.sstate()
        self.tree(self.work, "logs", ("logs",), log_file, 2)
        self.tree(self.work, "artifacts", ("artifacts",), artifact_file, MAX_DEPTH)
        self.file(self.work, "result.json", "result.json")
        self.stream.sendall(FRAME.pack(0, status))


def relay(port, completion):
    with socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM) as stream:
        stream.settimeout(SOCKET_TIMEOUT)
        stream.connect((socket.VMADDR_CID_HOST, port))
        with opened(WORK, DIR_FLAGS) as work:
            output = Output(stream, work)
            while not select.select([completion], [], [], SWEEP_SECONDS)[0]:
                output.sstate()
            # EOF without a complete record is an interrupted guest, not a
            # runner exit. Neither this status nor the files attest anything.
            record = completion.readline(5)
            if not record.endswith(b"\n") or not record[:-1].isdigit():
                raise ValueError("missing runner exit status")
            status = int(record)
            if status > 255:
                raise ValueError("runner exit status out of range")
            output.finish(status)
        # Keep the VM alive until the receiver has drained and closed the
        # stream. Half-close so a receiver checking for trailing data sees EOF.
        stream.shutdown(socket.SHUT_WR)
        if stream.recv(1):
            raise ValueError("unexpected data from output receiver")


if __name__ == "__main__":
    try:
        relay(int(sys.argv[1]), sys.stdin.buffer)
    except (OSError, ValueError) as error:
        sys.exit(f"obsr guest output: {error}")
