"""Extract regular APKBUILD files from the pinned aports archive."""

from pathlib import PurePosixPath

from common import Cache, Recipe, RECIPE_LIMIT, tar_stream


def collect(settings, cache: Cache, limit):
    commit = settings["commit"]
    url = f"{settings['archive']}/{commit}"
    rows = cache.index(url)
    if rows is None:
        rows = []
        with tar_stream(url, 64 << 20, 256 << 20, sample=limit is not None) as archive:
            for member in archive:
                path = PurePosixPath(member.name)
                if len(path.parts) != 4 or path.name != "APKBUILD":
                    continue
                if path.parts[0] != f"aports-{commit}" or ".." in path.parts:
                    raise ValueError(f"{url}: unexpected archive path {path}")
                identity = "/".join(path.parts[1:3])
                digest, reason = None, None
                if not member.isfile():
                    raise ValueError(f"{url}#{identity}: APKBUILD is not a regular file")
                if member.size > RECIPE_LIMIT:
                    reason = f"APKBUILD exceeds {RECIPE_LIMIT} bytes"
                else:
                    digest = cache.store(archive.extractfile(member).read()).name
                rows.append((identity, digest, reason))
                if limit is not None and len(rows) == limit:
                    break
        if not rows:
            raise ValueError(f"{url}: no APKBUILD entries")
        if limit is None:
            cache.write_index(url, rows)

    recipes = []
    for identity, digest, reason in rows[:limit]:
        path = cache.blob(digest) if digest is not None else None
        if digest is not None and path is None:
            raise ValueError(f"missing cached APKBUILD {digest} ({url}#{identity})")
        recipes.append(Recipe(identity, "APKBUILD", path, f"{url}#{identity}/APKBUILD", reason=reason))
    return recipes
