#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify native OBSR packages and, optionally, their signed release provenance."""

import argparse
from contextlib import nullcontext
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
    ARCHES, BINARY_LICENSES, GLIBC, MANIFEST, OSC, PAYLOAD, SHA256, WORKER, archive_names,
    elf_loads, file_mode, identity_flags, mapped_elf, package_root, parent_dirs,
    require_regular, safe_path, sha256, validate_identity,
)


MIB = 1024 * 1024
MAX_ARCHIVE = 512 * MIB
MAX_METADATA = 8 * MIB
MAX_ENTRIES = 65_536
BLOCK = tarfile.BLOCKSIZE
CHECKSUMS = "SHA256SUMS"
PREDICATE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
WORKFLOW = ".github/workflows/release.yml"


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


def copy_data(stream, size, *, out, digest):
    while size:
        chunk = read_exact(stream, min(size, MIB))
        digest.update(chunk)
        if out is not None:
            out.write(chunk)
        size -= len(chunk)


def package_files(name, path, root, scratch):
    required = {*PAYLOAD[name], *BINARY_LICENSES, MANIFEST}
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
            if rel not in required:
                raise ValueError(f"unexpected payload file: {member.name}")
            if member.mode != file_mode(rel) or not 0 <= member.size <= (
                    MAX_METADATA if rel == MANIFEST else MAX_ARCHIVE):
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


def version_tuple(value):
    parts = tuple(map(int, value.split(".")))
    return (*parts, 0) if len(parts) == 2 else parts


def check_host_binary(path, binary, glibc):
    result = subprocess.run(["readelf", "-l", "-d", "-W", "-V", path],
                            env={**os.environ, "LC_ALL": "C"}, capture_output=True,
                            encoding="utf-8", errors="replace")
    info = result.stdout
    if result.returncode or result.stderr:
        raise ValueError(f"cannot read ELF {binary}: {result.stderr.strip()}")
    if re.search(r"\((?:RPATH|RUNPATH|FILTER|AUXILIARY|AUDIT|DEPAUDIT)\)|"
                 r"\(FLAGS_1\).*NODEFLIB", info):
        raise ValueError(f"non-default ELF library lookup: {binary}")
    interpreters = re.findall(r"^\s+\[Requesting program interpreter: (/[^]\n]+)]$", info, re.M)
    if len(interpreters) != len(re.findall(r"^\s+INTERP\s", info, re.M)) or len(interpreters) > 1:
        raise ValueError(f"invalid ELF interpreter: {binary}")
    if interpreters:
        safe_path(interpreters[0][1:])
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^]/\n]+)]", info)
    if len(needed) != len(re.findall(r"\(NEEDED\)", info)):
        raise ValueError(f"invalid ELF dependency: {binary}")
    for dependency in needed:
        safe_path(dependency)
    versions = []
    if "Version needs section" in info:
        requirements = info.split("Version needs section", 1)[1]
        for version in re.findall(r"\bName: GLIBC_(\S+)", requirements):
            if fullmatch(GLIBC, version):
                versions.append(version_tuple(version))
            elif version == "ABI_DT_RELR":
                versions.append((2, 36, 0))
            elif version == "PRIVATE":
                raise ValueError(f"private GLIBC symbol requirement: {binary}")
            else:
                raise ValueError(f"unknown GLIBC requirement {version}: {binary}")
    if not interpreters or not versions:
        raise ValueError(f"{binary} must declare a glibc ABI requirement")
    if (maximum := max(versions)) > version_tuple(glibc):
        required = ".".join(map(str, maximum))
        raise ValueError(f"{binary} requires GLIBC {required}, above builder glibc {glibc}")


def check_embedded_agent(path, arch, record):
    if (not isinstance(record, dict) or record.keys() != {"offset", "length", "sha256"}
            or type(record["offset"]) is not int or type(record["length"]) is not int
            or not fullmatch(SHA256, record["sha256"])):
        raise ValueError("invalid embedded_agent record in manifest")
    offset, length, expected = record["offset"], record["length"], record["sha256"]
    end = offset + length
    with mapped_elf(path) as host:
        loads = elf_loads(host, 0, len(host), arch, path.name)
        if not 0 <= offset < end <= len(host):
            raise ValueError("embedded agent range is out of bounds")
        if not any(start <= offset and end <= stop for start, stop in loads):
            raise ValueError("embedded agent is outside a readable, non-writable PT_LOAD")
        elf_loads(host, offset, length, arch, "embedded agent", static=True)
        with memoryview(host)[offset:end] as guest:
            if hashlib.sha256(guest).hexdigest() != expected:
                raise ValueError("embedded agent digest mismatch")
    return expected


def verify_package(path, args, name, arch):
    root = package_root(name, args.version, arch)
    with tempfile.TemporaryDirectory(prefix="obsr-release-") as temp:
        scratch = Path(temp)
        files = package_files(name, path, root, scratch)
        manifest = json_load((scratch / MANIFEST).read_bytes())
        glibc = manifest.get("glibc") if isinstance(manifest, dict) else None
        embedded = manifest.get("embedded_agent") if isinstance(manifest, dict) else None
        if manifest != {
            "name": name, "version": args.version, "arch": arch, "repo": args.repo,
            "tag": args.tag, "commit": args.commit, "files": files, "glibc": glibc,
            "embedded_agent": embedded,
        }:
            raise ValueError("MANIFEST.json identity or file inventory/digests do not match")
        if not fullmatch(GLIBC, glibc):
            raise ValueError("invalid builder glibc version in manifest")
        binary = PAYLOAD[name][0]
        executable = scratch / Path(binary).name
        guest_digest = check_embedded_agent(executable, arch, embedded)
        check_host_binary(executable, binary, glibc)
        return glibc, guest_digest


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


def check_inventory(directory, expected):
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError(f"not a real directory: {directory}")
    actual = {entry.name for entry in directory.iterdir()}
    if actual != expected:
        raise ValueError(f"asset inventory mismatch in {directory}; "
                         f"missing: {sorted(expected - actual)}, "
                         f"unexpected: {sorted(actual - expected)}")


def collect(args):
    directories = {f"release-{arch}": arch for arch in ARCHES}
    check_inventory(args.incoming, directories.keys())
    paths = {}
    for dirname, arch in directories.items():
        directory = args.incoming / dirname
        filenames = archive_names(args.version, arch)
        check_inventory(directory, filenames.keys())
        for name in filenames:
            paths[name] = require_regular(directory / name)

    args.out.mkdir(parents=True, exist_ok=True)
    check_inventory(args.out, set())
    with tempfile.TemporaryDirectory(prefix=".collect-", dir=args.out) as temp:
        stage = Path(temp)
        with (stage / CHECKSUMS).open("x", encoding="ascii", newline="\n") as sums:
            for name, path in sorted(paths.items()):
                digest = hashlib.sha256()
                with path.open("rb") as source, (stage / name).open("xb") as target:
                    copy_data(source, os.fstat(source.fileno()).st_size, out=target, digest=digest)
                sums.write(f"{digest.hexdigest()}  {name}\n")
        for name in sorted(paths):
            os.link(stage / name, args.out / name)
        os.link(stage / CHECKSUMS, args.out / CHECKSUMS)


def verify(args):
    validate_identity(args)
    if args.mode == "collect":
        collect(args)
        return
    release = args.mode == "release"
    architectures = ARCHES if release else (args.arch,)
    expected = {arch: archive_names(args.version, arch) for arch in architectures}
    inventory = {filename for pair in expected.values() for filename in pair}
    check_inventory(args.directory, inventory | {CHECKSUMS} if release else inventory)
    paths = {name: require_regular(args.directory / name) for name in inventory}
    if release:
        checksums = require_regular(args.directory / CHECKSUMS)
        subjects = read_checksums(checksums, inventory)
        for name, digest in subjects.items():
            if sha256(paths[name]) != digest:
                raise ValueError(f"SHA256SUMS digest mismatch: {name}")
        subjects[CHECKSUMS] = sha256(checksums)
        if args.bundle is not None:
            verify_bundle(args.bundle, args.directory, args, subjects)

    for arch, pair in expected.items():
        metadata = {}
        for filename, name in pair.items():
            try:
                metadata[name] = verify_package(paths[filename], args, name, arch)
            except (OSError, ValueError, EOFError, RecursionError, tarfile.TarError, zlib.error) as error:
                raise ValueError(f"{filename}: {error}") from error
        if metadata[WORKER][0] != metadata[OSC][0]:
            raise ValueError(f"worker and osc builder glibc versions differ for {arch}")
        if metadata[WORKER][1] != metadata[OSC][1]:
            raise ValueError(f"worker and osc embedded agent digests differ for {arch}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("package", "release", "collect"):
        command = modes.add_parser(mode)
        identity_flags(command)
        if mode == "collect":
            command.add_argument("incoming", type=Path)
            command.add_argument("--out", required=True, type=Path)
        else:
            command.add_argument("directory", type=Path)
            if mode == "release":
                command.add_argument("--bundle", type=Path)
            else:
                command.add_argument("--arch", choices=ARCHES, required=True)
    try:
        verify(parser.parse_args())
    except (OSError, ValueError, RecursionError, subprocess.CalledProcessError) as error:
        sys.exit(f"cannot verify release: {error}")


if __name__ == "__main__":
    main()
