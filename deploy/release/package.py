#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Package the native release build outputs without recording host metadata."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile


ARCHES = ("x86_64", "aarch64")
NAMES = ("obsr-worker", "obsr-osc", "obsr-native-runner")
WORKER, OSC, RUNNER = NAMES
PAYLOAD = {
    WORKER: ("bin/obsr-worker", "systemd/obsr-worker.service",
             "systemd/obsr-worker@.service", "worker.example.yaml"),
    OSC: ("bin/osc",),
    RUNNER: ("native-runner.cpio", "NOTICE", "packages.json", "sources.json"),
}
BINARY_LICENSES = tuple(f"licenses/{name}" for name in (
    "GPL-2.0.txt", "GPL-3.0.txt", "THIRD-PARTY-LICENSES.html", "libsolv-LICENSE.BSD",
))
MANIFEST = "MANIFEST.json"
SHA256 = r"[0-9a-f]{64}"
COMMIT = r"[0-9a-f]{40}"
GLIBC = r"[0-9]+\.[0-9]+(?:\.[0-9]+)?"
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
DEPLOY = Path(__file__).resolve().parents[1]


def identity_flags(parser, *, arch_required):
    parser.add_argument("--arch", choices=ARCHES, required=arch_required)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)


def validate_identity(args):
    if not re.fullmatch(VERSION, args.version) or args.tag != f"v{args.version}":
        raise ValueError("expected version X.Y.Z and corresponding tag vX.Y.Z")
    if (not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", args.repo)
            or args.repo.split("/")[1] in (".", "..")):
        raise ValueError("expected repository owner/name")
    if not re.fullmatch(COMMIT, args.commit):
        raise ValueError("expected a full lowercase git commit SHA")


def package_root(name, version, arch):
    return f"{name}-{version}-{arch}"


def file_mode(name):
    return 0o755 if name in (PAYLOAD[WORKER][0], PAYLOAD[OSC][0]) else 0o644


def safe_path(path):
    if (not path or any(part in ("", ".", "..") for part in path.split("/"))
            or "\\" in path or any(ord(char) < 32 or ord(char) == 127 for char in path)):
        raise ValueError(f"unsafe archive path: {path!r}")
    return path


def parent_dirs(files):
    dirs = {""}
    for name in files:
        while "/" in name:
            name = name.rsplit("/", 1)[0]
            dirs.add(name)
    return dirs


def require_regular(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"not a regular file: {path}")
    return path


def license_tree(root):
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError(f"not a real license directory: {root}")
    for path in root.iterdir():
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            yield from license_tree(path)
        elif stat.S_ISREG(mode):
            yield path
        else:
            raise ValueError(f"unsupported license entry: {path}")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def payload(args, name):
    if name == RUNNER:
        files = {path: require_regular(args.runner / path) for path in PAYLOAD[name]}
        files.update({safe_path(p.relative_to(args.runner).as_posix()): p
                      for p in license_tree(args.runner / "licenses")})
        if "licenses/OBSR.txt" not in files:
            raise ValueError("runner is missing licenses/OBSR.txt")
        return files

    binary, *worker_files = PAYLOAD[name]
    files = {binary: require_regular(args.binaries / binary)}
    files.update({path: require_regular(DEPLOY / "worker" / Path(path).name)
                  for path in worker_files})
    files.update({path: require_regular(args.binaries / path) for path in BINARY_LICENSES})
    return files


def pack(path, args, name, files, glibc):
    manifest = {
        "name": name, "version": args.version, "arch": args.arch, "repo": args.repo,
        "tag": args.tag, "commit": args.commit, "glibc": glibc,
        "files": {name: sha256(source) for name, source in files.items()},
    }
    manifest_bytes = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    root = package_root(name, args.version, args.arch)
    dirs = parent_dirs(files)
    with (path.open("xb") as output,
          gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as zipped,
          tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as tar):
        for rel in sorted(dirs | files.keys() | {MANIFEST}):
            member = tarfile.TarInfo(f"{root}/{rel}" if rel else root)
            member.mtime = args.mtime
            if rel in dirs:
                member.type = tarfile.DIRTYPE
                member.mode = 0o755
                tar.addfile(member)
            elif rel == MANIFEST:
                member.size = len(manifest_bytes)
                tar.addfile(member, io.BytesIO(manifest_bytes))
            else:
                member.mode = file_mode(rel)
                with files[rel].open("rb") as stream:
                    member.size = os.fstat(stream.fileno()).st_size
                    tar.addfile(member, stream)


def make_packages(args):
    validate_identity(args)
    if not 0 <= args.mtime <= 0o77777777777:
        raise ValueError("--mtime does not fit a USTAR timestamp")
    glibc = require_regular(args.binaries / "builder-glibc-version").read_text().strip()
    if not re.fullmatch(GLIBC, glibc):
        raise ValueError(f"invalid builder glibc version: {glibc!r}")
    args.out.mkdir(parents=True, exist_ok=True)
    filenames = {name: package_root(name, args.version, args.arch) + ".tar.gz" for name in NAMES}
    for filename in filenames.values():
        dest = args.out / filename
        if os.path.lexists(dest):
            raise FileExistsError(f"package already exists: {dest}")
    with tempfile.TemporaryDirectory(prefix=".packages-", dir=args.out) as temp:
        for name, filename in filenames.items():
            pack(Path(temp) / filename, args, name, payload(args, name),
                 None if name == RUNNER else glibc)
        for source in sorted(Path(temp).iterdir()):
            # A preexisting package is a collision, not an update.
            os.link(source, args.out / source.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    identity_flags(parser, arch_required=True)
    parser.add_argument("--mtime", required=True, type=int)
    for flag in ("binaries", "runner", "out"):
        parser.add_argument(f"--{flag}", required=True, type=Path)
    try:
        make_packages(parser.parse_args())
    except (OSError, ValueError, tarfile.TarError) as error:
        sys.exit(f"cannot package release: {error}")


if __name__ == "__main__":
    main()
