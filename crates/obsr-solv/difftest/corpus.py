"""Materialize the pinned corpus, or acquire its binary inputs for regeneration."""

import base64
import hashlib
import json
from pathlib import Path
import sys
import tomllib
from urllib.request import urlopen


def digest(content):
    return hashlib.sha256(content).hexdigest()


def validate(content, sha256, name):
    actual = digest(content)
    if actual != sha256:
        raise ValueError(f"{name}: expected SHA-256 {sha256}, got {actual}")
    return content


def filename(url):
    return url.rsplit("/", 1)[-1]


def acquire(workdir, pkg, cache):
    destination = workdir / pkg["file"]
    if cache and (source := cache / pkg["file"]).exists():
        content = validate(source.read_bytes(), pkg["sha256"], source)
        destination.write_bytes(content)
        return
    failures = []
    for url in filter(None, (pkg["url"], pkg.get("mirror"))):
        try:
            with urlopen(url, timeout=30) as response:
                content = validate(response.read(), pkg["sha256"], url)
        except (OSError, ValueError) as err:
            failures.append(f"{url}: {err}")
        else:
            destination.write_bytes(content)
            return
    raise SystemExit("\n".join(failures))


def main(mode, workdir, cache):
    testdir = Path(__file__).resolve().parent
    with (testdir / "corpus.toml").open("rb") as manifest:
        repos = tomllib.load(manifest)["repository"]
    if mode == "snapshot":
        for repo in repos:
            name = repo["name"]
            source = testdir / "corpus" / f"{name}.solv.b64"
            content = base64.b64decode(b"".join(source.read_bytes().split()), validate=True)
            validate(content, repo["solv_sha256"], source)
            (workdir / f"{name}.solv").write_bytes(content)
    elif mode == "fetch":
        for repo in repos:
            repo["convert"] = True
    elif mode == "pack":
        for repo in repos:
            source = workdir / f"{repo['name']}.solv"
            content = source.read_bytes()
            source.with_suffix(".solv.b64").write_bytes(base64.encodebytes(content))
            print(f"{digest(content)}  {source.name}")
        return
    else:
        raise SystemExit(f"invalid corpus mode: {mode}")

    for repo in repos:
        for pkg in repo["packages"]:
            pkg["file"] = filename(pkg["url"])
            if mode == "fetch":
                acquire(workdir, pkg, cache)
    json.dump(repos, sys.stdout)


if __name__ == "__main__":
    _, mode, workdir, *cache_arg = sys.argv
    cache = Path(cache_arg[0]) if cache_arg else None
    main(mode, Path(workdir), cache)
