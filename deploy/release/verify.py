#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify native OBSR packages and, optionally, their signed release provenance."""

import argparse
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

from package import (
    ARCHES, BINARY_LICENSES, COMMIT, GLIBC, MANIFEST, NAMES, OSC, PAYLOAD, RUNNER,
    SHA256, WORKER, file_mode, identity_flags, package_root, parent_dirs, require_regular,
    safe_path, sha256, validate_identity,
)


MIB = 1024 * 1024
MAX_ARCHIVE = 512 * MIB
MAX_METADATA = 8 * MIB
MAX_CPIO = 256 * MIB
MAX_ENTRIES = 65_536
BLOCK = tarfile.BLOCKSIZE
CHECKSUMS = "SHA256SUMS"
RELEASE_ARCH = "x86_64"
MACHINES = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}
LIB_DIRS = ("lib64", "usr/lib64", "lib", "usr/lib")
RUNNER_TOOLS = ("obsr/runner", "obsr/modprobe", "obsr/mkfs.ext4",
                "usr/bin/rpm", "usr/bin/rpmdb", "usr/bin/chroot")
MOUNT_DIRS = {"proc", "sys", "dev", "buildroot"}
# These are the guest ABI and wire metadata emitted by bundle/overlay.py.
PROTOCOL = {"version": 1, "transport": "af-vsock-3lane-v1", "major": 1,
            "minor_min": 0, "minor_max": 0}
PROFILE_ID = r"[A-Za-z0-9_.:-]{1,255}"
PREDICATE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
WORKFLOW = ".github/workflows/release.yml"
RPM_ORIGIN = "https://download.opensuse.org/distribution/leap/15.6/repo/oss"
SOURCE_ORIGIN = "https://download.opensuse.org/source/distribution/leap/15.6/repo/oss/src"
RPM_TOKEN = r"[A-Za-z0-9_+~.^-]+"


def fullmatch(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON field: {key!r}")
        obj[key] = value
    return obj


def json_load(data):
    def reject_constant(value):
        raise ValueError(f"invalid JSON constant: {value}")

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def read_exact(stream, length):
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("truncated archive")
    return data


def read_padding(stream, size):
    if any(read_exact(stream, size)):
        raise ValueError("nonzero archive padding")


def copy_data(stream, size, *, out=None, digest=None):
    while size:
        chunk = read_exact(stream, min(size, MIB))
        if digest is not None:
            digest.update(chunk)
        if out is not None:
            out.write(chunk)
        size -= len(chunk)


def package_files(name, path, root, scratch):
    required = set(PAYLOAD[name]) | {MANIFEST}
    if name == RUNNER:
        required.add("licenses/OBSR.txt")
        inspect = {"native-runner.cpio", "packages.json", "sources.json", MANIFEST}
    else:
        required.update(BINARY_LICENSES)
        inspect = {PAYLOAD[name][0], MANIFEST}

    files, dirs = {}, set()
    last = mtime = None
    size = count = 0
    with gzip.open(path, "rb") as stream:
        while (header := read_exact(stream, BLOCK)) != bytes(BLOCK):
            count += 1
            if count > MAX_ENTRIES:
                raise ValueError("too many tar members")
            member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            if member.type not in (tarfile.DIRTYPE, tarfile.REGTYPE):
                raise ValueError(f"unsupported tar member type: {member.name!r}")
            # Reject extensions/alternate path encodings rather than interpreting
            # something different from the USTAR archive delivered to consumers.
            if header != member.tobuf(tarfile.USTAR_FORMAT, "utf-8", "strict"):
                raise ValueError(f"noncanonical USTAR header: {member.name!r}")
            safe_path(member.name)
            if member.name == root:
                rel = ""
            elif member.name.startswith(root + "/"):
                rel = member.name[len(root) + 1:]
            else:
                raise ValueError(f"tar member outside {root}: {member.name!r}")
            if rel in files or rel in dirs:
                raise ValueError(f"duplicate tar member: {member.name}")
            if last is not None and rel <= last:
                raise ValueError(f"unsorted tar member: {member.name}")
            last = rel
            if rel and rel.rpartition("/")[0] not in dirs:
                raise ValueError(f"missing tar parent directory: {member.name}")
            if mtime is None:
                mtime = member.mtime
            if (any((member.uid, member.gid, member.uname, member.gname, member.linkname,
                     member.devmajor, member.devminor))
                    or member.mtime != mtime or mtime < 0):
                raise ValueError(f"unexpected tar owner, time or link metadata: {member.name}")
            if member.isdir():
                if member.size or member.mode != 0o755:
                    raise ValueError(f"invalid tar directory metadata: {member.name}")
                dirs.add(rel)
                continue
            if rel not in required and not (name == RUNNER and rel.startswith("licenses/")):
                raise ValueError(f"unexpected payload file: {member.name}")
            if member.mode != file_mode(rel) or not 0 <= member.size <= (
                    MAX_METADATA if rel in {MANIFEST, "packages.json", "sources.json"} else
                    MAX_CPIO if rel == "native-runner.cpio" else MAX_ARCHIVE):
                raise ValueError(f"invalid tar file mode or size: {member.name}")
            size += member.size
            if size > MAX_ARCHIVE:
                raise ValueError("uncompressed package exceeds size limit")
            digest = hashlib.sha256()
            dest = (scratch / Path(rel).name).open("xb") if rel in inspect else nullcontext()
            with dest as out:
                copy_data(stream, member.size, out=out, digest=digest)
            files[rel] = digest.hexdigest()
            read_padding(stream, -member.size % BLOCK)
        # The first zero block was the loop sentinel. Require a full terminator,
        # only tar record padding after it, and EOF to check the gzip CRC.
        read_padding(stream, BLOCK)
        tail = stream.read(tarfile.RECORDSIZE)
        if len(tail) >= tarfile.RECORDSIZE or len(tail) % BLOCK or any(tail):
            raise ValueError("unexpected data after the tar terminator")

    if missing := required - files.keys():
        raise ValueError(f"missing payload files: {', '.join(sorted(missing))}")
    if dirs != parent_dirs(files):
        raise ValueError("unexpected tar directory inventory")
    del files[MANIFEST]
    return files


@dataclass
class Elf:
    interpreter: str | None
    needed: list[str]
    glibc: tuple[int, ...] | None


def version_tuple(value):
    parts = tuple(map(int, value.split(".")))
    return (*parts, 0) if len(parts) == 2 else parts


def inspect_elf(path, arch, label, *, check_glibc=False):
    flags = ["-h", "-l", "-d", "-W"]
    if check_glibc:
        flags.append("-V")
    result = subprocess.run(["readelf", *flags, path],
                            env={**os.environ, "LC_ALL": "C"}, capture_output=True,
                            encoding="utf-8", errors="replace")
    info = result.stdout
    if result.returncode or result.stderr:
        raise ValueError(f"cannot read ELF {label}: {result.stderr.strip()}")
    if not all(re.search(pattern, info, re.M) for pattern in (
            r"^\s*Class:\s+ELF64$", r"^\s*Data:.*little endian$",
            rf"^\s*Machine:\s+{re.escape(MACHINES[arch])}$",
            r"^\s*Type:\s+(?:DYN|EXEC)\b", r"^\s+LOAD\s")):
        raise ValueError(f"expected loadable little-endian {arch} ELF64: {label}")
    if re.search(r"\((?:RPATH|RUNPATH|FILTER|AUXILIARY|AUDIT|DEPAUDIT)\)|"
                 r"\(FLAGS_1\).*NODEFLIB", info):
        raise ValueError(f"non-default ELF library lookup: {label}")
    interpreters = re.findall(r"^\s+\[Requesting program interpreter: (/[^]\n]+)]$", info, re.M)
    if len(interpreters) != len(re.findall(r"^\s+INTERP\s", info, re.M)) or len(interpreters) > 1:
        raise ValueError(f"invalid ELF interpreter: {label}")
    if interpreters:
        safe_path(interpreters[0][1:])
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^]/\n]+)]", info)
    if len(needed) != len(re.findall(r"\(NEEDED\)", info)):
        raise ValueError(f"invalid ELF dependency: {label}")
    for dependency in needed:
        safe_path(dependency)
    glibc = []
    if check_glibc and "Version needs section" in info:
        requirements = info.split("Version needs section", 1)[1]
        for version in re.findall(r"\bName: GLIBC_(\S+)", requirements):
            if fullmatch(GLIBC, version):
                glibc.append(version_tuple(version))
            elif version == "ABI_DT_RELR":
                glibc.append((2, 36, 0))
            elif version == "PRIVATE":
                raise ValueError(f"private GLIBC symbol requirement: {label}")
            else:
                raise ValueError(f"unknown GLIBC requirement {version}: {label}")
    return Elf(interpreters[0] if interpreters else None, needed, max(glibc, default=None))


def check_host_binary(scratch, name, arch, glibc):
    binary = PAYLOAD[name][0]
    elf = inspect_elf(scratch / Path(binary).name, arch, binary, check_glibc=True)
    if not elf.interpreter or not elf.glibc:
        raise ValueError(f"{binary} must declare a glibc ABI requirement")
    if elf.glibc > version_tuple(glibc):
        required = ".".join(map(str, elf.glibc))
        raise ValueError(f"{binary} requires GLIBC {required}, above builder glibc {glibc}")


@dataclass
class CpioEntry:
    mode: int
    offset: int
    size: int
    target: str | None


def guest_name(name):
    parts = safe_path(name).lower().split("/")
    leaf = parts[-1]
    if ({"boot", "modules", "init"}.intersection(parts)
            or leaf.startswith(("vmlinuz", "vmlinux", "image", "bzimage", "zimage", "uimage",
                                "initrd", "initramfs"))
            or leaf.endswith(".ko") or ".ko." in leaf):
        raise ValueError(f"forbidden kernel, init, initrd or module entry: {name}")
    if (parts[0] in MOUNT_DIRS and len(parts) > 1 and name != "dev/console"
            or parts[0] == "obsr" and name not in {
                "obsr", "obsr/profile", "obsr/protocol", *RUNNER_TOOLS[:3],
            }):
        raise ValueError(f"unexpected runner overlay entry: {name}")


def cpio_entries(stream):
    entries, inodes = {}, set()
    end = os.fstat(stream.fileno()).st_size
    if end > MAX_CPIO:
        raise ValueError("runner newc exceeds size limit")
    while True:
        header = read_exact(stream, 110)
        if not re.fullmatch(rb"070701[0-9a-fA-F]{104}", header):
            raise ValueError("runner must be an uncompressed newc archive")
        ino, mode, uid, gid, nlink, mtime, size, devmaj, devmin, rmaj, rmin, namesz, check = (
            int(header[offset:offset + 8], 16) for offset in range(6, 110, 8)
        )
        if not 2 <= namesz <= 4096:
            raise ValueError("invalid newc name length")
        raw_name = read_exact(stream, namesz)
        if raw_name[-1] or b"\0" in raw_name[:-1]:
            raise ValueError("invalid newc name terminator")
        name = raw_name[:-1].decode("utf-8")
        read_padding(stream, -(110 + namesz) % 4)
        offset = stream.tell()
        if offset + size + (-size % 4) > end:
            raise ValueError(f"truncated newc data: {name}")
        if uid or gid or nlink != 1 or mtime or devmaj or devmin or check or not ino or ino in inodes:
            raise ValueError(f"invalid newc metadata or hard link: {name}")
        if name == "TRAILER!!!":
            if mode or size or rmaj or rmin or end != offset:
                raise ValueError("invalid newc trailer or data following it")
            break
        if len(entries) >= MAX_ENTRIES:
            raise ValueError("too many newc entries")
        if name in entries:
            raise ValueError(f"duplicate newc member: {name}")
        if name == ".":
            if entries or not stat.S_ISDIR(mode):
                raise ValueError("invalid newc root directory")
        else:
            guest_name(name)
            parent = entries.get(name.rpartition("/")[0] or ".")
            if parent is None or not stat.S_ISDIR(parent.mode):
                raise ValueError(f"missing newc parent directory: {name}")
        if name == "dev/console":
            if mode != stat.S_IFCHR | 0o600 or (rmaj, rmin, size) != (5, 1, 0):
                raise ValueError("invalid newc console device")
        elif (rmaj or rmin or mode & 0o7000
              or stat.S_IFMT(mode) not in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK)
              or stat.S_ISDIR(mode) and size):
            raise ValueError(f"unsupported newc entry type or mode: {name}")
        target = None
        if stat.S_ISLNK(mode):
            if not 0 < size < 4096:
                raise ValueError(f"invalid newc symlink length: {name}")
            target = read_exact(stream, size).decode("utf-8")
            if "\\" in target or any(ord(c) < 32 or ord(c) == 127 for c in target):
                raise ValueError(f"invalid newc symlink target: {name}")
        else:
            stream.seek(offset + size)
        read_padding(stream, -size % 4)
        inodes.add(ino)
        entries[name] = CpioEntry(mode, offset, size, target)
    return entries


def resolve_guest(entries, name):
    pending = deque(name.split("/"))
    path, links = [], 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not path:
                raise ValueError(f"symlink escapes the runner: {name}")
            path.pop()
            continue
        candidate = "/".join((*path, part))
        if candidate not in entries:
            raise FileNotFoundError(f"missing runner path {candidate} (resolving {name})")
        entry = entries[candidate]
        if entry.target is not None:
            links += 1
            if links > 40:
                raise ValueError(f"symlink loop in runner: {name}")
            if entry.target.startswith("/"):
                path.clear()
            pending.extendleft(reversed(entry.target.split("/")))
        else:
            path.append(part)
            if pending and not stat.S_ISDIR(entry.mode):
                raise ValueError(f"runner lookup traverses a non-directory: {name}")
    return "/".join(path) or "."


def runner_record(stream, entries, name):
    entry = entries.get(name)
    if entry is None or entry.mode != stat.S_IFREG | 0o644 or not 0 < entry.size <= 4096:
        raise ValueError(f"missing or invalid runner record: {name}")
    stream.seek(entry.offset)
    return json_load(read_exact(stream, entry.size))


def check_runner(scratch, arch):
    with (scratch / "native-runner.cpio").open("rb") as stream:
        entries = cpio_entries(stream)
        for name in MOUNT_DIRS | {"obsr", "."}:
            if name not in entries or not stat.S_ISDIR(entries[name].mode):
                raise ValueError(f"missing or invalid runner directory: {name}")
        if "dev/console" not in entries:
            raise ValueError("missing runner console device")
        profile = runner_record(stream, entries, "obsr/profile")
        if (not isinstance(profile, dict)
                or profile.keys() != {"id", "bootstrap_id", "bootstrap_sha256", "architecture"}
                or profile["architecture"] != arch
                or not fullmatch(SHA256, profile["bootstrap_sha256"])
                or any(not fullmatch(PROFILE_ID, profile[key]) for key in ("id", "bootstrap_id"))):
            raise ValueError(f"invalid runner profile for {arch}")
        protocol = runner_record(stream, entries, "obsr/protocol")
        if protocol != PROTOCOL or any(type(protocol[key]) is not type(value)
                                       for key, value in PROTOCOL.items()):
            raise ValueError("invalid runner protocol")

        elfs = {}
        staged = scratch / "runner-elf"
        for name, entry in entries.items():
            if entry.target is not None:
                resolve_guest(entries, name)
            elif stat.S_ISREG(entry.mode) and entry.size >= 4:
                stream.seek(entry.offset)
                if stream.read(4) == b"\x7fELF":
                    stream.seek(entry.offset)
                    with staged.open("wb") as target:
                        copy_data(stream, entry.size, out=target)
                    elfs[name] = inspect_elf(staged, arch, name)

        for name in RUNNER_TOOLS:
            try:
                target = resolve_guest(entries, name)
            except FileNotFoundError as error:
                raise ValueError(f"missing runner tool: {name}") from error
            if target not in elfs or not entries[target].mode & 0o111:
                raise ValueError(f"runner tool is not an executable ELF: {name}")
            if name.startswith("obsr/") and name != target:
                raise ValueError(f"runner entry point must be a regular ELF: {name}")
        agent = elfs["obsr/runner"]
        if agent.interpreter or agent.needed:
            raise ValueError("runner agent must be static")
        for name, elf in elfs.items():
            if elf.interpreter:
                try:
                    loader = resolve_guest(entries, elf.interpreter)
                except FileNotFoundError as error:
                    raise ValueError(f"missing PT_INTERP {elf.interpreter} for {name}") from error
                if loader not in elfs or not entries[loader].mode & 0o111:
                    raise ValueError(f"invalid PT_INTERP {elf.interpreter} for {name}")
            for library in elf.needed:
                for directory in LIB_DIRS:
                    try:
                        target = resolve_guest(entries, f"{directory}/{library}")
                    except FileNotFoundError:
                        continue
                    if target in elfs:
                        break
                    raise ValueError(f"DT_NEEDED {library} for {name} is not an ELF")
                else:
                    raise ValueError(f"missing DT_NEEDED {library} for {name}")


def source_metadata(scratch, args, arch):
    packages = json_load((scratch / "packages.json").read_bytes())
    sources = json_load((scratch / "sources.json").read_bytes())
    if (not isinstance(packages, dict) or packages.keys() != {"architecture", "packages"}
            or packages["architecture"] != arch or not isinstance(packages["packages"], list)
            or not packages["packages"]):
        raise ValueError(f"invalid runner packages metadata for {arch}")
    if not isinstance(sources, dict) or sources.keys() != {"obsr", "rust", "cargo", "rpm"}:
        raise ValueError("invalid runner source metadata")
    if sources["obsr"] != {"revision": args.commit,
                           "url": f"https://github.com/{args.repo}/tree/{args.commit}"}:
        raise ValueError("runner source revision or repository does not match the release")
    rust = sources["rust"]
    if (not isinstance(rust, dict)
            or rust.keys() != {"version", "revision", "target", "url", "musl_build_recipe"}
            or not fullmatch(RPM_TOKEN, rust["version"]) or not fullmatch(COMMIT, rust["revision"])
            or rust["target"] != f"{arch}-unknown-linux-musl"
            or rust["url"] != f"https://static.rust-lang.org/dist/rustc-{rust['version']}-src.tar.xz"
            or rust["musl_build_recipe"] != (
                f"https://github.com/rust-lang/rust/tree/{rust['revision']}/src/ci/docker")):
        raise ValueError("invalid Rust source metadata")
    cargo = sources["cargo"]
    if not isinstance(cargo, list):
        raise ValueError("invalid Cargo source metadata")
    crates = set()
    for crate in cargo:
        if (not isinstance(crate, dict) or crate.keys() != {"name", "version", "license", "url"}
                or any(not fullmatch(RPM_TOKEN, crate[key]) for key in ("name", "version"))
                or not isinstance(crate["license"], str) or not crate["license"]
                or crate["url"] != (f"https://static.crates.io/crates/{crate['name']}/"
                                     f"{crate['name']}-{crate['version']}.crate")):
            raise ValueError("invalid Cargo source entry")
        key = (crate["name"], crate["version"])
        if key in crates:
            raise ValueError(f"duplicate Cargo source entry: {key}")
        crates.add(key)
    rpm = {}
    for item in packages["packages"]:
        if (not isinstance(item, dict)
                or item.keys() != {"name", "epoch", "version", "release", "arch", "sha256", "url",
                                   "license", "source_rpm"}
                or any(not fullmatch(RPM_TOKEN, item[key]) for key in ("name", "version", "release"))
                or not fullmatch(r"[0-9]+", item["epoch"])
                or item["arch"] not in (arch, "noarch") or not fullmatch(SHA256, item["sha256"])
                or not isinstance(item["license"], str) or item["license"] in ("", "(none)")
                or not fullmatch(RPM_TOKEN + r"\.src\.rpm", item["source_rpm"])):
            raise ValueError("invalid runner RPM metadata")
        name, source = item["name"], item["source_rpm"]
        url = (f"{RPM_ORIGIN}/{item['arch']}/"
               f"{name}-{item['version']}-{item['release']}.{item['arch']}.rpm")
        if item["url"] != url or name in rpm:
            raise ValueError(f"invalid or duplicate runner RPM: {name}")
        rpm[name] = {"name": source, "url": f"{SOURCE_ORIGIN}/{source}"}
    if sources["rpm"] != rpm:
        raise ValueError("runner RPM sources do not match the packaged RPM inventory")


def verify_package(path, args, name, arch):
    root = package_root(name, args.version, arch)
    with tempfile.TemporaryDirectory(prefix="obsr-release-") as temp:
        scratch = Path(temp)
        files = package_files(name, path, root, scratch)
        manifest = json_load((scratch / MANIFEST).read_bytes())
        glibc = manifest.get("glibc") if isinstance(manifest, dict) else None
        if manifest != {
            "name": name, "version": args.version, "arch": arch, "repo": args.repo,
            "tag": args.tag, "commit": args.commit, "files": files, "glibc": glibc,
        }:
            raise ValueError("MANIFEST.json identity or file inventory/digests do not match")
        if name == RUNNER:
            if glibc is not None:
                raise ValueError("runner must not declare a host glibc minimum")
            source_metadata(scratch, args, arch)
            check_runner(scratch, arch)
        else:
            if not fullmatch(GLIBC, glibc):
                raise ValueError("invalid builder glibc version in manifest")
            check_host_binary(scratch, name, arch, glibc)
        return glibc


def read_checksums(path, expected):
    entries = {}
    with path.open("rb") as stream:
        for _ in expected:
            line = stream.readline(1024)
            match = re.fullmatch(rb"([0-9a-f]{64}) [ *]([A-Za-z0-9_.-]+)\n", line)
            if not match:
                raise ValueError("malformed SHA256SUMS record")
            digest, name = (value.decode("ascii") for value in match.groups())
            if name not in expected or name in entries:
                raise ValueError(f"unknown or duplicate SHA256SUMS name: {name}")
            entries[name] = digest
        if stream.read(1):
            raise ValueError("extra SHA256SUMS records")
    return entries


def verify_statement(results, args, subjects):
    if not isinstance(results, list) or len(results) != 1:
        raise ValueError("expected exactly one verified release attestation in the bundle")
    try:
        verified = results[0]["verificationResult"]
        statement = verified["statement"]
        cert = verified["signature"]["certificate"]
        signed_subjects = statement["subject"]
        predicate_type = statement["predicateType"]
        predicate = statement["predicate"]
        definition = predicate["buildDefinition"]
        build_type = definition["buildType"]
        workflow = definition["externalParameters"]["workflow"]
        dependencies = definition["resolvedDependencies"]
        runner = definition["internalParameters"]["github"]["runner_environment"]
        builder = predicate["runDetails"]["builder"]["id"]
    except (KeyError, IndexError, TypeError) as error:
        raise ValueError("malformed verified SLSA statement") from error
    if predicate_type != PREDICATE or build_type != BUILD_TYPE:
        raise ValueError("expected GitHub Actions SLSA v1 provenance")
    if not isinstance(signed_subjects, list) or len(signed_subjects) != len(subjects):
        raise ValueError("signed release subject inventory does not match")
    for subject in signed_subjects:
        if (not isinstance(subject, dict) or not isinstance(subject.get("name"), str)
                or subject["name"] not in subjects):
            raise ValueError("unknown or malformed signed release subject")
    if ({item["name"] for item in signed_subjects} != subjects.keys()
            or any(item.get("digest") != {"sha256": subjects[item["name"]]} for item in signed_subjects)):
        raise ValueError("signed release subject names or digests do not match")

    repo = f"https://github.com/{args.repo}"
    ref = f"refs/tags/{args.tag}"
    signer = f"{repo}/{WORKFLOW}@{ref}"
    pinned = {"subjectAlternativeName": signer, "buildSignerURI": signer,
              "buildSignerDigest": args.commit, "sourceRepositoryURI": repo,
              "sourceRepositoryDigest": args.commit, "sourceRepositoryRef": ref,
              "runnerEnvironment": "github-hosted"}
    # gh enforces the GitHub-issued certificate constraints. Also require the
    # exact signer URI and check that provenance describes the same source/build.
    if not isinstance(cert, dict) or any(cert.get(key) != value for key, value in pinned.items()):
        raise ValueError("verified certificate does not match the release source and signer")
    if (workflow != {"ref": ref, "repository": repo, "path": WORKFLOW}
            or dependencies != [{"uri": f"git+{repo}@{ref}", "digest": {"gitCommit": args.commit}}]
            or builder != signer or runner != "github-hosted"):
        raise ValueError("signed release source repository, ref, commit or workflow does not match")


def verify_bundle(bundle, directory, args, subjects):
    require_regular(bundle)
    for name in sorted(subjects):
        result = subprocess.run([
            "gh", "attestation", "verify", str((directory / name).resolve()),
            "--hostname", "github.com", "--bundle", str(bundle.resolve()), "--format", "json",
            "--repo", args.repo, "--predicate-type", PREDICATE,
            "--signer-workflow", f"{args.repo}/{WORKFLOW}",
            "--source-ref", f"refs/tags/{args.tag}", "--source-digest", args.commit,
            "--signer-digest", args.commit, "--deny-self-hosted-runners",
        ], check=True, stdout=subprocess.PIPE)
        try:
            verify_statement(json_load(result.stdout), args, subjects)
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from error


def verify(args):
    validate_identity(args)
    release = args.mode == "release"
    arch = RELEASE_ARCH if release else args.arch
    expected = {package_root(name, args.version, arch) + ".tar.gz": name for name in NAMES}
    inventory = set(expected)
    if release:
        inventory.add(CHECKSUMS)
    actual = {entry.name for entry in args.directory.iterdir()}
    if actual != inventory:
        raise ValueError(f"asset inventory mismatch; missing: {sorted(inventory - actual)}, "
                         f"unexpected: {sorted(actual - inventory)}")
    paths = {name: require_regular(args.directory / name) for name in inventory}
    if release:
        subjects = read_checksums(paths[CHECKSUMS], expected)
        for name, digest in subjects.items():
            if sha256(paths[name]) != digest:
                raise ValueError(f"SHA256SUMS digest mismatch: {name}")
        subjects[CHECKSUMS] = sha256(paths[CHECKSUMS])
        if args.bundle is not None:
            verify_bundle(args.bundle, args.directory, args, subjects)

    glibc = {}
    for filename, name in expected.items():
        try:
            glibc[name] = verify_package(paths[filename], args, name, arch)
        except (OSError, ValueError, EOFError, RecursionError, tarfile.TarError, zlib.error) as error:
            raise ValueError(f"{filename}: {error}") from error
    if glibc[WORKER] != glibc[OSC]:
        raise ValueError(f"worker and osc builder glibc versions differ for {arch}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("package", "release"):
        command = modes.add_parser(mode)
        identity_flags(command)
        command.add_argument("directory", type=Path)
        if mode == "release":
            command.add_argument("--arch", choices=(RELEASE_ARCH,))
            command.add_argument("--bundle", type=Path)
        else:
            command.add_argument("--arch", choices=ARCHES, required=True)
    try:
        verify(parser.parse_args())
    except (OSError, ValueError, RecursionError, subprocess.CalledProcessError) as error:
        sys.exit(f"cannot verify release: {error}")


if __name__ == "__main__":
    main()
