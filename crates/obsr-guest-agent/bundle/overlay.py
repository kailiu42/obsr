#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

from collections import deque
import json
import os
from pathlib import Path
import re
import stat
import sys


MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_PROFILE_BYTES = 4096
MAX_PATH_BYTES = 4096
MAX_ENTRIES = 65_536
PROTOCOL = {
    "version": 1,
    "transport": "af-vsock-3lane-v1",
    "major": 1,
    "minor_min": 0,
    "minor_max": 0,
}


def path_bytes(path):
    data = path.encode("utf-8")
    if not data or len(data) >= MAX_PATH_BYTES or any(byte < 32 or byte == 127 for byte in data):
        raise ValueError(f"invalid overlay path: {path!r}")
    return data


class Archive:
    def __init__(self, output):
        self.output = output
        self.inode = 0
        self.size = 0

    def pad(self, size):
        self.output.write(b"\0" * (-size % 4))

    def header(self, name, mode, size=0, device=(0, 0)):
        if self.inode == MAX_ENTRIES and name != "TRAILER!!!":
            raise ValueError("runner overlay has too many entries")
        name = path_bytes(name) + b"\0"
        header_size = 110 + len(name)
        self.size += header_size + (-header_size % 4) + size + (-size % 4)
        if self.size > MAX_ARCHIVE_BYTES:
            raise ValueError("runner overlay exceeds 256 MiB")
        self.inode += 1
        fields = (
            self.inode, mode, 0, 0, 1, 0, size, 0, 0,
            *device, len(name), 0,
        )
        if not all(0 <= value <= 0xFFFFFFFF for value in fields):
            raise ValueError("newc field exceeds 32 bits")
        header = b"070701" + "".join(f"{value:08x}" for value in fields).encode("ascii")
        self.output.write(header)
        self.output.write(name)
        self.pad(header_size)

    def directory(self, name, permissions=0o755):
        self.header(name, stat.S_IFDIR | permissions)

    def regular(self, name, path, permissions):
        with path.open("rb") as source:
            size = os.fstat(source.fileno()).st_size
            self.header(name, stat.S_IFREG | permissions, size)
            remaining = size
            while remaining:
                data = source.read(min(remaining, 1024 * 1024))
                if not data:
                    raise ValueError(f"truncated input: {path}")
                self.output.write(data)
                remaining -= len(data)
            if source.read(1):
                raise ValueError(f"input grew while archiving: {path}")
        self.pad(size)

    def data(self, name, mode, data):
        self.header(name, mode, len(data))
        self.output.write(data)
        self.pad(len(data))


MOUNT_POINTS = {"proc", "sys", "dev", "buildroot"}
MODULE_TREES = {"lib/modules", "lib64/modules", "usr/lib/modules", "usr/lib64/modules"}
RESERVED = {"init", "obsr", "dev/console", "TRAILER!!!"}
FORBIDDEN = {
    "bin/init", "sbin/init", "usr/bin/init", "usr/sbin/init",
    "home", "root", "run",
    "etc/passwd", "etc/passwd-", "etc/group", "etc/group-",
    "etc/shadow", "etc/shadow-", "etc/gshadow", "etc/gshadow-",
    "etc/ssh", "etc/ssl/private", "etc/sudoers", "etc/sudoers.d",
    "etc/hostname", "etc/hosts", "etc/resolv.conf", "etc/machine-id",
    "etc/NetworkManager/system-connections", "etc/sysconfig/network",
    "etc/zypp/credentials.d", "var/lib/dbus/machine-id",
}


def include_tree(archive, root, directory):
    for path in sorted(directory.iterdir()):
        name = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if name in RESERVED:
            raise ValueError(f"reserved overlay path: {name}")
        if name in MODULE_TREES or path.name.endswith(".ko") or ".ko." in path.name:
            raise ValueError(f"kernel modules belong to the base initrd: {name}")
        prefix, slash, _ = name.partition("/")
        if name in FORBIDDEN or (slash and prefix in MOUNT_POINTS):
            raise ValueError(f"forbidden overlay path: {name}")
        if name in MOUNT_POINTS and not stat.S_ISDIR(mode):
            raise ValueError(f"expected a real mount directory: {name}")
        permissions = mode & 0o777
        if stat.S_ISDIR(mode):
            archive.directory(name, permissions)
            include_tree(archive, root, path)
        elif stat.S_ISREG(mode):
            archive.regular(name, path, permissions)
        elif stat.S_ISLNK(mode):
            target = os.readlink(path)
            data = path_bytes(target)
            _resolve(root, name, path.parent, target, 1)
            archive.data(name, stat.S_IFLNK | 0o777, data)
        else:
            raise ValueError(f"unsupported tooling entry: {name}")


def resolve(root, name, links_seen=None):
    """Return the real path for a guest path, resolving absolute links within root."""
    return _resolve(root, name, root, os.fspath(name), 0, links_seen)


def _resolve(root, name, parent, target, links, links_seen=None):
    pending = deque(target.split("/"))
    path = root if target.startswith("/") else parent
    directory = True
    while pending:
        part = pending.popleft()
        if not directory:
            raise ValueError(f"overlay lookup traverses a non-directory: {name}")
        if part in {"", "."}:
            continue
        if part == "..":
            if path == root:
                raise ValueError(f"symlink escapes the overlay: {name}")
            path = path.parent
            continue
        entry = path / part
        try:
            mode = entry.lstat().st_mode
        except FileNotFoundError as error:
            missing = entry.relative_to(root)
            raise ValueError(f"missing overlay path: {missing} (resolving {name})") from error
        if stat.S_ISLNK(mode):
            if links_seen is not None:
                links_seen.append(entry)
            links += 1
            if links > 40:
                raise ValueError(f"cyclic or too many overlay symlinks: {name}")
            target = os.readlink(entry)
            path_bytes(target)
            if target.startswith("/"):
                path = root
            pending.extendleft(reversed(target.split("/")))
        else:
            path = entry
            directory = stat.S_ISDIR(mode)
    if path == root and not root.is_dir():
        raise ValueError(f"expected a tooling root directory: {root}")
    return path


def require_tool(root, name):
    mode = resolve(root, name).lstat().st_mode
    if not stat.S_ISREG(mode) or not mode & 0o111:
        raise ValueError(f"expected an executable bootstrap tool at /{name}")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate profile key: {key!r}")
        result[key] = value
    return result


def read_profile(path):
    with path.open("rb") as source:
        data = source.read(MAX_PROFILE_BYTES + 1)
    if len(data) > MAX_PROFILE_BYTES:
        raise ValueError("runner profile exceeds 4096 bytes")
    try:
        profile = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"invalid runner profile JSON: {error}") from error
    if (
        not isinstance(profile, dict)
        or profile.keys() != {"id", "bootstrap_id", "bootstrap_sha256", "architecture"}
        or not all(isinstance(value, str) for value in profile.values())
        or profile["architecture"] not in {"x86_64", "aarch64"}
        or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,255}", profile["id"])
        or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,255}", profile["bootstrap_id"])
        or not re.fullmatch(r"[0-9a-fA-F]{64}", profile["bootstrap_sha256"])
    ):
        raise ValueError("invalid runner profile")
    return data


def main(root, runner, profile, modprobe, mkfs):
    profile_data = read_profile(profile)
    for tool in ("usr/bin/rpm", "usr/bin/rpmdb", "usr/bin/chroot"):
        require_tool(root, tool)

    archive = Archive(sys.stdout.buffer)
    archive.directory(".")
    include_tree(archive, root, root)
    for name in sorted(MOUNT_POINTS):
        if not (root / name).is_dir():
            archive.directory(name)
    archive.header("dev/console", stat.S_IFCHR | 0o600, device=(5, 1))
    archive.directory("obsr")
    archive.data("obsr/profile", stat.S_IFREG | 0o644, profile_data)
    archive.data(
        "obsr/protocol",
        stat.S_IFREG | 0o644,
        json.dumps(PROTOCOL, separators=(",", ":")).encode("ascii"),
    )
    archive.regular("obsr/runner", runner, 0o755)
    archive.regular("obsr/modprobe", modprobe, 0o755)
    archive.regular("obsr/mkfs.ext4", mkfs, 0o755)
    archive.header("TRAILER!!!", 0)


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit("usage: overlay.py TOOL_ROOT RUNNER PROFILE MODPROBE MKFS_EXT4")
    try:
        main(*(Path(value) for value in sys.argv[1:]))
    except (OSError, ValueError) as error:
        sys.exit(f"cannot package runner overlay: {error}")
