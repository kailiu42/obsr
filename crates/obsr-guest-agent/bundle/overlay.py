#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

import os
from collections import deque
from pathlib import Path
import stat
import sys


class Archive:
    def __init__(self, output):
        self.output = output
        self.inode = 0

    def pad(self, size):
        self.output.write(b"\0" * (-size % 4))

    def header(self, name, mode, size=0, device=(0, 0)):
        name = os.fsencode(name) + b"\0"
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
        self.pad(len(header) + len(name))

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

    def symlink(self, name, path):
        target = os.fsencode(os.readlink(path))
        self.header(name, stat.S_IFLNK | 0o777, len(target))
        self.output.write(target)
        self.pad(len(target))


MOUNT_POINTS = {"proc", "sys", "dev", "buildroot"}
MODULE_TREES = {"lib/modules", "lib64/modules", "usr/lib/modules", "usr/lib64/modules"}


def include_tree(archive, root, directory):
    for path in sorted(directory.iterdir()):
        name = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if name in {"init", "obsr", "dev/console", "TRAILER!!!"}:
            raise ValueError(f"reserved overlay path: {name}")
        if name in MODULE_TREES or path.name.endswith(".ko") or ".ko." in path.name:
            raise ValueError(f"kernel modules belong to the base initrd: {name}")
        if name in MOUNT_POINTS and not stat.S_ISDIR(mode):
            raise ValueError(f"expected a real mount directory: {name}")
        permissions = mode & 0o777
        if stat.S_ISDIR(mode):
            archive.directory(name, permissions)
            include_tree(archive, root, path)
        elif stat.S_ISREG(mode):
            archive.regular(name, path, permissions)
        elif stat.S_ISLNK(mode):
            archive.symlink(name, path)
        else:
            raise ValueError(f"unsupported tooling entry: {name}")


def resolve_tool(root, name):
    # Absolute links are absolute in the guest, never in the packaging host.
    resolved = []
    pending = deque(name.split("/"))
    links = 0
    while pending:
        part = pending.popleft()
        if part in {"", "."}:
            continue
        if part == "..":
            if not resolved:
                raise ValueError(f"tool symlink escapes the overlay: {name}")
            resolved.pop()
            continue
        path = root.joinpath(*resolved, part)
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            links += 1
            if links > 40:
                raise ValueError(f"too many tool symlinks: {name}")
            target = os.readlink(path)
            if target.startswith("/"):
                resolved.clear()
            pending.extendleft(reversed(target.split("/")))
        else:
            resolved.append(part)
    mode = root.joinpath(*resolved).lstat().st_mode
    if not stat.S_ISREG(mode) or not mode & 0o111:
        raise ValueError(f"expected an executable bootstrap tool at /{name}")


def main(root, runner, profile, modprobe, mkfs):
    for tool in ("usr/bin/rpm", "usr/bin/rpmdb", "usr/bin/chroot"):
        resolve_tool(root, tool)

    archive = Archive(sys.stdout.buffer)
    archive.directory(".")
    include_tree(archive, root, root)
    for name in sorted(MOUNT_POINTS):
        if not (root / name).is_dir():
            archive.directory(name)
    archive.header("dev/console", stat.S_IFCHR | 0o600, device=(5, 1))
    archive.directory("obsr")
    archive.regular("obsr/runner", runner, 0o755)
    archive.regular("obsr/profile", profile, 0o644)
    archive.regular("obsr/modprobe", modprobe, 0o755)
    archive.regular("obsr/mkfs.ext4", mkfs, 0o755)
    archive.header("TRAILER!!!", 0)


if __name__ == "__main__":
    try:
        main(*(Path(value) for value in sys.argv[1:]))
    except (OSError, ValueError) as error:
        sys.exit(f"cannot package runner overlay: {error}")
