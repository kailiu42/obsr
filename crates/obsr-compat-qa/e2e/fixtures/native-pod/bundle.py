"""Lock a runtime evidence plan and seal a redacted case projection."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys


def leaf(name):
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name) is None:
        raise ValueError(f"invalid name: {name!r}")
    return name


def write(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def read_lock(work):
    expected = work / "expected.json"
    data = expected.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if (work / "expected.sha256").read_text().strip() != digest:
        raise ValueError("expected.json differs from the pre-run lock")
    return json.loads(data), digest


def lock(work, source):
    data = source.read_bytes()
    expected = json.loads(data)
    if expected["schema"] != 1 or expected["runtime"] != work.name:
        raise ValueError("lock runtime must match the group directory name")
    work.mkdir(mode=0o700)
    write(work / "expected.json", data)
    write(work / "expected.sha256", hashlib.sha256(data).hexdigest().encode() + b"\n")


def seal(work, case, observation, inputs):
    _, digest = read_lock(work)
    directory = work / "cases" / leaf(case)
    raw = directory / "raw"
    if raw.resolve(strict=True) != raw:
        raise ValueError("capture directory is not a direct child of the bundle")
    proofs = []
    for argument in inputs:
        source, name = argument.split("=", 1)
        path = raw / leaf(name)
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"empty, missing or indirect capture: {path}")
        with path.open("rb") as stream:
            digest_file = hashlib.file_digest(stream, "sha256").hexdigest()
        proofs.append({"source": leaf(source), "file": name, "sha256": digest_file})
    if len({proof["sha256"] for proof in proofs}) != len(proofs):
        raise ValueError("duplicate capture content in case")
    sealed = {"case": case, "lock_sha256": digest, "proofs": proofs,
              "observation": json.loads(observation.read_bytes())}
    write(directory / "sealed.json", (json.dumps(sealed, indent=2) + "\n").encode())


def main(args):
    os.umask(0o077)
    command, workspace, *inputs = args
    work = Path(workspace).resolve()
    if command == "lock" and len(inputs) == 1 and work.name in ("kind", "userns", "kata"):
        lock(work, Path(inputs[0]))
    elif command == "check-lock" and len(inputs) == 1:
        expected, _ = read_lock(work)
        if expected["schema"] != 1 or work.name != inputs[0] or expected["runtime"] != inputs[0]:
            raise ValueError("wrong runtime lock")
    elif command == "seal" and len(inputs) >= 3:
        seal(work, inputs[0], Path(inputs[1]), inputs[2:])
    else:
        raise ValueError("invalid bundle command or arguments")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (KeyError, OSError, ValueError) as error:
        sys.exit(f"native Pod evidence: {error}")
