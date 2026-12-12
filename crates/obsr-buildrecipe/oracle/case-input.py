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
    "spec": "input.spec",
    "version": "input.txt",
    "rich": "input.txt",
}
with (root / "case.toml").open("rb") as manifest:
    case = tomllib.load(manifest)


def check_path(name):
    if "\\" in name or "\0" in name or any(
        part in ("", ".", "..") for part in name.split("/")
    ):
        raise ValueError(f"invalid case-relative path {name!r}")


def read(name):
    check_path(name)
    path = (root / name).resolve(strict=True)
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"path escapes case directory: {name!r}")
    return base64.b64encode(path.read_bytes()).decode("ascii")


if not case["arches"]:
    raise ValueError("at least one architecture is required")
case["input"] = read(case.get("input", kinds[kind]) if kind == "spec" else kinds[kind])
case["configs"] = [read(path) for path in case.get("configs", [])]
if kind == "spec":
    includes = case.get("includes", {})
    for name in includes:
        if "/" in name or "\0" in name or name in ("", ".", ".."):
            raise ValueError(f"invalid include filename {name!r}")
    case["includes"] = {name: read(path) for name, path in includes.items()}
elif kind == "expand":
    case.setdefault("requests", [])
json.dump(case, sys.stdout, ensure_ascii=True)
