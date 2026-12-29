#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Package the native release build outputs without recording host metadata."""

import argparse
from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import mmap
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tarfile
import tempfile


ARCHES = ("x86_64", "aarch64")
NAMES = ("obsr-worker", "obsr-osc")
WORKER, OSC = NAMES
PAYLOAD = {
    WORKER: ("bin/obsr-worker", "systemd/obsr-worker.service",
             "systemd/obsr-worker@.service", "worker.example.yaml"),
    OSC: ("bin/osc",),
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
ELF_IDENT = b"\x7fELF\x02\x01\x01"  # ELF64, little-endian, current version
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
DYNAMIC_ENTRY = struct.Struct("<qQ")
MACHINES = {"x86_64": 62, "aarch64": 183}
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PF_X, PF_W, PF_R = 1, 2, 4
SHT_NULL, SHT_DYNAMIC, SHT_NOBITS = 0, 6, 8
DT_NULL, DT_NEEDED = 0, 1


def identity_flags(parser):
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


def archive_names(version, arch):
    return {package_root(name, version, arch) + ".tar.gz": name for name in NAMES}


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


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextmanager
def mapped_elf(path):
    with require_regular(path).open("rb") as stream:
        if os.fstat(stream.fileno()).st_size < ELF_HEADER.size:
            raise ValueError(f"truncated ELF header: {path}")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            yield data


def elf_loads(data, base, length, arch, label, *, static=False):
    """Validate file-backed ELF structures within the given slice, not its parent mmap."""
    def require_range(offset, size):
        if size and (offset > length or size > length - offset):
            raise ValueError(f"truncated or out-of-bounds ELF data: {label}")

    def check_dynamic(offset, size):
        if not size or size % DYNAMIC_ENTRY.size:
            raise ValueError(f"invalid ELF dynamic table: {label}")
        for pos in range(base + offset, base + offset + size, DYNAMIC_ENTRY.size):
            tag, _ = DYNAMIC_ENTRY.unpack_from(data, pos)
            if tag == DT_NULL:
                return
            if tag == DT_NEEDED:
                raise ValueError(f"{label} must be static (has DT_NEEDED)")
        raise ValueError(f"unterminated ELF dynamic table: {label}")

    if not 0 <= base <= len(data) or not ELF_HEADER.size <= length <= len(data) - base:
        raise ValueError(f"truncated or out-of-bounds ELF header: {label}")
    (ident, kind, machine, version, entry, phoff, shoff, _, ehsize,
     phentsize, phnum, shentsize, shnum, shstrndx) = ELF_HEADER.unpack_from(data, base)
    if not (ident.startswith(ELF_IDENT) and kind in (2, 3) and machine == MACHINES[arch]
            and version == 1 and ehsize == ELF_HEADER.size):
        raise ValueError(f"expected loadable little-endian {arch} ELF64: {label}")

    if phentsize != PROGRAM_HEADER.size or not 0 < phnum < 0xffff or phoff < ehsize:
        raise ValueError(f"invalid ELF program header table: {label}")
    require_range(phoff, phentsize * phnum)
    loads, executable_entry = [], False
    for pos in range(base + phoff, base + phoff + phentsize * phnum, phentsize):
        kind, flags, offset, addr, _, size, memsize, align = PROGRAM_HEADER.unpack_from(data, pos)
        if kind == 0:  # PT_NULL has no defined fields.
            continue
        require_range(offset, size)
        if kind == PT_LOAD:
            if (size > memsize or addr + memsize > 1 << 64
                    or align > 1 and (align & (align - 1) or (addr - offset) % align)):
                raise ValueError(f"invalid ELF PT_LOAD: {label}")
            if flags & PF_X and addr <= entry < addr + size:
                executable_entry = True
            if not static and size and flags & PF_R and not flags & PF_W:
                loads.append((offset, offset + size))
        elif static and kind == PT_INTERP:
            raise ValueError(f"{label} must be static (has PT_INTERP)")
        elif static and kind == PT_DYNAMIC:
            check_dynamic(offset, size)
    if not executable_entry:
        raise ValueError(f"ELF entry point is not in executable file data: {label}")

    if shoff:
        # Release toolchains use ordinary section numbering; never mistake an
        # extended or incomplete table for a deliberately sectionless ELF.
        if (shoff < ehsize or shentsize != SECTION_HEADER.size
                or not 0 < shnum < 0xff00 or shstrndx >= shnum):
            raise ValueError(f"invalid ELF section header table: {label}")
        require_range(shoff, shentsize * shnum)
        for pos in range(base + shoff, base + shoff + shentsize * shnum, shentsize):
            _, kind, _, _, offset, size, _, _, _, _ = SECTION_HEADER.unpack_from(data, pos)
            if kind not in (SHT_NULL, SHT_NOBITS):
                require_range(offset, size)
            if static and kind == SHT_DYNAMIC:
                check_dynamic(offset, size)
    elif shnum or shstrndx:
        raise ValueError(f"missing ELF section header table: {label}")
    return loads


def embedded_record(path, arch, agent, digest):
    with mapped_elf(path) as host:
        for start, end in elf_loads(host, 0, len(host), arch, path):
            offset = host.find(agent, start, end)
            if offset != -1:
                return {"offset": offset, "length": len(agent), "sha256": digest}
    raise ValueError(f"complete embedded agent not found in a readable, non-writable PT_LOAD: {path}")


def payload(args, name):
    binary, *worker_files = PAYLOAD[name]
    files = {binary: require_regular(args.binaries / binary)}
    files.update({path: require_regular(DEPLOY / "worker" / Path(path).name)
                  for path in worker_files})
    files.update({path: require_regular(args.binaries / path) for path in BINARY_LICENSES})
    return files


def pack(path, args, name, files, glibc, embedded_agent):
    manifest = {
        "name": name, "version": args.version, "arch": args.arch, "repo": args.repo,
        "tag": args.tag, "commit": args.commit, "glibc": glibc, "embedded_agent": embedded_agent,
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
    filenames = archive_names(args.version, args.arch)
    for filename in filenames:
        dest = args.out / filename
        if os.path.lexists(dest):
            raise FileExistsError(f"package already exists: {dest}")
    with (mapped_elf(args.agent) as agent,
          tempfile.TemporaryDirectory(prefix=".packages-", dir=args.out) as temp):
        elf_loads(agent, 0, len(agent), args.arch, "guest agent", static=True)
        digest = hashlib.sha256(agent).hexdigest()
        for filename, name in filenames.items():
            files = payload(args, name)
            embedded = embedded_record(files[PAYLOAD[name][0]], args.arch, agent, digest)
            pack(Path(temp) / filename, args, name, files, glibc, embedded)
        for source in sorted(Path(temp).iterdir()):
            # A preexisting package is a collision, not an update.
            os.link(source, args.out / source.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    identity_flags(parser)
    parser.add_argument("--arch", choices=ARCHES, required=True)
    parser.add_argument("--mtime", required=True, type=int)
    for flag in ("binaries", "agent", "out"):
        parser.add_argument(f"--{flag}", required=True, type=Path)
    try:
        make_packages(parser.parse_args())
    except (OSError, ValueError, tarfile.TarError) as error:
        sys.exit(f"cannot package release: {error}")


if __name__ == "__main__":
    main()
