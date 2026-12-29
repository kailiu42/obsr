#!/usr/bin/env python3
"""Assemble file descriptors and keep complete local logs and package payloads."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile


def describe(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"not a regular evidence file: {path}")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            size += len(block)
            digest.update(block)
    if size == 0:
        raise ValueError(f"empty evidence file: {path}")
    return {"name": path.name, "bytes": size, "sha256": digest.hexdigest()}


def capture(path, id, boundary, end=None):
    file = describe(path)
    if end is not None and end != file["bytes"]:
        raise ValueError(f"captured log length does not match observed EOF: {path}")
    return {
        "id": id,
        "first_byte": 0,
        "end_byte": file["bytes"],
        "boundary": boundary,
        "file": file,
    }


def run_process(id, output, command, **kwargs):
    if not command:
        raise ValueError("missing observed command")
    with output.open("xb") as log:
        result = subprocess.run(
            command, stdout=log, stderr=subprocess.STDOUT, check=False, **kwargs
        )
    return {
        "exit_code": result.returncode,
        "command": command,
        "log": capture(output, id, "process_eof"),
    }


def process(args):
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    return run_process(args.id, args.output, command)


def tar_member(stream, name):
    with tarfile.open(fileobj=stream, mode="r|", ignore_zeros=True) as archive:
        for member in archive:
            if member.name.removeprefix("./") == name and member.isfile():
                member_stream = archive.extractfile(member)
                if not member.mode & 0o111 or member.size > 4096 or member_stream is None:
                    raise ValueError(f"expected a small executable archive member: {name}")
                with member_stream:
                    return member_stream.read()
    raise ValueError(f"missing archive member: {name}")


def extract_package(format, package_path, output):
    path = package_path.resolve()
    probe = "usr/bin/obsr-check-probe"
    if format in ("debian", "yocto"):
        name = "opt/obsr-check-a/ptest/run-ptest" if format == "yocto" else probe
        tar = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(path)])
        payload = tar_member(io.BytesIO(tar), name)
    elif format == "rpm":
        cpio = subprocess.check_output(["rpm2cpio", str(path)])
        payload = subprocess.check_output(
            ["cpio", "--quiet", "-i", "--to-stdout", "./" + probe, probe], input=cpio
        )
    elif format == "arch":
        members = subprocess.check_output(["bsdtar", "-tf", str(path)], text=True)
        name = next((name for name in members.splitlines()
                     if name.removeprefix("./") == probe), None)
        if name is None:
            raise ValueError(f"missing archive member: {probe}")
        payload = subprocess.check_output(["bsdtar", "-xOf", str(path), name])
    else:
        with gzip.open(path, "rb") as stream:
            payload = tar_member(stream, probe)
    if not payload or len(payload) > 4096:
        raise ValueError("missing fixture payload or unexpected payload length")
    with output.open("xb") as target:
        target.write(payload)
    return {"file": describe(package_path), "payload": describe(output)}


def package(args):
    return extract_package(args.format, args.package, args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    files = commands.add_parser("file", help="describe a captured regular file")
    files.add_argument("path", type=Path)
    files.set_defaults(run=lambda args: describe(args.path))
    logs = commands.add_parser("process", help="run a command and capture its unfiltered log")
    logs.add_argument("id")
    logs.add_argument("output", type=Path)
    logs.add_argument("command", nargs=argparse.REMAINDER)
    logs.set_defaults(run=process)
    packages = commands.add_parser("package", help="extract the fixture payload using package tools")
    packages.add_argument("format", choices=["rpm", "debian", "arch", "alpine", "yocto"])
    packages.add_argument("package", type=Path)
    packages.add_argument("output", type=Path)
    packages.set_defaults(run=package)
    args = parser.parse_args()
    print(json.dumps(args.run(args), sort_keys=True))


if __name__ == "__main__":
    main()
