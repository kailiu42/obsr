"""Read Arch package versions and package commits from the pinned state tree."""

from pathlib import PurePosixPath
import re

from common import Cache, Recipe, RECIPE_LIMIT, parallel, read_bytes, tar_stream


def project_slug(pkgbase):
    """Match Arch devtools' gitlab_project_convert_name, not the package identity."""
    name = re.sub(r"([a-zA-Z0-9]+)\+([a-zA-Z]+)", r"\1-\2", pkgbase)
    name = re.sub(r"[^a-zA-Z0-9_.-]", "-", name.replace("+", "plus"))
    name = re.sub(r"[_-]{2,}", "-", name)
    return "unix-tree" if name == "tree" else name


def collect(settings, cache: Cache, limit):
    base, ref = settings["packaging"], settings["commit"]
    state_url = f"{base}/state/-/archive/{ref}/state-{ref}.tar.gz"
    repositories = set(settings["repositories"])
    counts = dict.fromkeys(repositories, 0)
    packages = []
    with tar_stream(state_url, 8 << 20, 64 << 20) as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if len(path.parts) != 3 or path.parts[1] not in repositories:
                continue
            if not member.isfile() or path.parts[0] != f"state-{ref}":
                raise ValueError(f"{state_url}: unexpected archive member {path}")
            pkgbase, version, _tag, commit = archive.extractfile(member).read(1024).decode().split()
            if not re.fullmatch(r"[A-Za-z0-9@._+-]+", pkgbase) or not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise ValueError(f"invalid {state_url} record for {path}")
            if pkgbase != path.name:
                raise ValueError(f"{state_url}: pkgbase {pkgbase!r} differs from {path}")
            repo = path.parts[1]
            counts[repo] += 1
            packages.append((repo, pkgbase, version, commit))
    if not all(counts.values()):
        raise ValueError(f"{state_url}: empty repository in {counts}")

    def fetch(row):
        repo, pkgbase, version, commit = row
        url = f"{base}/packages/{project_slug(pkgbase)}/-/raw/{commit}/PKGBUILD"
        path, reason = cache.resolve(url, lambda: read_bytes(url, RECIPE_LIMIT))
        return Recipe(f"{repo}/{pkgbase}", "PKGBUILD", path, url, version, reason)

    return parallel(fetch, sorted(packages)[:limit])
