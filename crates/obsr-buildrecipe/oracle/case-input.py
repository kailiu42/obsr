"""Encode a case for the oracle's stdin, without mounting host files."""

import base64
import json
from pathlib import Path
import sys
import tomllib

kind, directory = sys.argv[1:]
root = Path(directory)
kinds = {
    "prjconf": "input.conf",
    "macros": "input.macros",
    "expand": "input.repo",
    "version": "input.txt",
    "rich": "input.txt",
}
with (root / "case.toml").open("rb") as manifest:
    case = tomllib.load(manifest)


def read(name):
    path = Path(name)
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"invalid case-relative path {name!r}")
    return base64.b64encode((root / path).read_bytes()).decode("ascii")


if not case["arches"]:
    raise ValueError("at least one architecture is required")
case["input"] = read(kinds[kind])
case["configs"] = [read(path) for path in case.get("configs", [])]
case.setdefault("requests", [])
json.dump(case, sys.stdout, ensure_ascii=True)
