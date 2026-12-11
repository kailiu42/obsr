"""Prepare immutable OBS config snapshots and emit the recipe case paths."""

from argparse import ArgumentParser
from fnmatch import fnmatchcase
from hashlib import sha256
import json
from pathlib import Path
import re
from subprocess import check_output, run
from tempfile import TemporaryDirectory
import tomllib
from urllib.parse import quote

here = Path(__file__).resolve().parent
parser = ArgumentParser(description=__doc__)
parser.add_argument("--out", type=Path, default=here.parents[2] / "target/recipe-corpus")
args = parser.parse_args()
args.out.mkdir(parents=True, exist_ok=True)
out = args.out.resolve()
tag, commit = (here.parent / "oracle/OBS_BUILD_REF").read_text().split()
with (here / "manifest.toml").open("rb") as source:
    manifest = tomllib.load(source)


def git(path, *args):
    return check_output(["git", "-C", path, *args], text=True).strip()


def checkout():
    dest = out / "obs-build"
    if not dest.is_dir():
        with TemporaryDirectory(dir=out) as temp:
            scratch = Path(temp) / "upstream"
            scratch.mkdir()
            git(scratch, "init", "-q")
            git(
                scratch, "fetch", "--depth=1", "https://github.com/openSUSE/obs-build.git",
                f"refs/tags/{tag}:refs/tags/{tag}",
            )
            if git(scratch, "rev-parse", f"refs/tags/{tag}^{{commit}}") != commit:
                raise ValueError(f"upstream tag {tag} does not point at {commit}")
            git(scratch, "checkout", "-q", "--detach", commit)
            scratch.rename(dest)
    if git(dest, "rev-parse", "HEAD") != commit or git(dest, "status", "--porcelain"):
        raise ValueError(f"invalid cached upstream checkout: {dest}")
    return dest


def snapshot(entry):
    digest = entry["sha256"]
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError(f"invalid sha256 {digest!r}")
    cache = out / "snapshots"
    cache.mkdir(exist_ok=True)
    filename = cache / digest
    if not filename.is_file():
        project = quote(entry["project"], safe=":")
        revision = int(entry["revision"])
        url = f"https://api.opensuse.org/public/source/{project}/_config?rev={revision}"
        with TemporaryDirectory(dir=cache) as temp:
            scratch = Path(temp) / "download"
            run(
                [
                    "curl", "--fail", "--silent", "--show-error", "--retry", "3",
                    "--retry-all-errors", "--connect-timeout", "10", "--max-time", "40",
                    "--max-filesize", "1048576", "--output", scratch, url,
                ],
                check=True,
            )
            if sha256(scratch.read_bytes()).hexdigest() != digest:
                raise ValueError(f"sha256 mismatch for {url}")
            scratch.rename(filename)
    if sha256(filename.read_bytes()).hexdigest() != digest:
        raise ValueError(f"sha256 mismatch in cached snapshot {filename}")
    return filename


upstream = checkout()
inputs = {
    f"build:{name}": upstream / name
    for name in git(upstream, "ls-files", "--", "configs").splitlines()
    if fnmatchcase(name, manifest["upstream_configs"])
}
cases = {
    "upstream-" + filename.stem: [filename]
    for filename in inputs.values()
}
for entry in manifest["source"]:
    key = "obs:" + entry["id"]
    if key in inputs:
        raise ValueError(f"duplicate source {key}")
    inputs[key] = snapshot(entry)
for project in manifest["project"]:
    case = "project-" + project["id"]
    if case in cases:
        raise ValueError(f"duplicate project {case}")
    cases[case] = [inputs[layer] for layer in project["layers"]]
arches = json.dumps(manifest["arches"], ensure_ascii=True)

dest = out / "cases"
for case, layers in sorted(cases.items()):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", case) or not layers:
        raise ValueError(f"empty or invalid case {case!r}")
    directory = dest / case
    directory.mkdir(parents=True, exist_ok=True)
    paths = [f"layer-{index}.conf" for index in range(len(layers) - 1)]
    for src, name in zip(layers, [*paths, "input.conf"], strict=True):
        (directory / name).write_bytes(src.read_bytes())
    (directory / "case.toml").write_text(
        f"arches = {arches}\nconfigs = {json.dumps(paths)}\nprobe_macros = true\n",
        encoding="utf-8",
    )
    print(directory)
