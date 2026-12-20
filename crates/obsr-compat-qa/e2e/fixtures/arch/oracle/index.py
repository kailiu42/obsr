#!/usr/bin/env python3
"""Check each target's index-to-artifact links before comparing package semantics."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(contents):
    result = {}
    for section in contents.decode().strip().split("\n\n"):
        tag, *values = section.splitlines()
        require(tag.startswith("%") and tag.endswith("%"), f"invalid index field: {tag}")
        require(tag not in result and values, f"duplicate or empty field: {tag}")
        result[tag] = values
    return result


def archive(path, sections):
    packages = {}
    with tarfile.open(path, mode="r:gz") as index:
        for member in index:
            if member.isdir():
                continue
            directory, *part = member.name.split("/")
            require(
                member.isfile() and directory and len(part) == 1 and part[0] in sections,
                f"unexpected index member: {member.name}",
            )
            entries = packages.setdefault(directory, {})
            name = part[0]
            require(name not in entries, f"duplicate index member: {member.name}")
            entries[name] = fields(index.extractfile(member).read())
    for directory, entries in packages.items():
        require(entries.keys() == sections, f"{directory}: missing index member")
        desc = entries["desc"]
        require(
            directory == f'{single(desc, "%NAME%")}-{single(desc, "%VERSION%")}',
            f"{directory}: archive path does not identify the indexed package",
        )
    return packages


def single(desc, key):
    values = desc[key]
    require(len(values) == 1, f"expected one value for {key}")
    return values[0]


def check_aliases(directory, name):
    for stem in ("db", "files"):
        for end in ("", ".sig"):
            short = directory / f"{name}.{stem}{end}"
            long = directory / f"{name}.{stem}.tar.gz{end}"
            require(
                short.read_bytes() == long.read_bytes() and short.stat().st_size,
                f"{short.name}: empty or differing short and long index names",
            )


def check_pkginfo(pkg, desc):
    raw = subprocess.check_output(["bsdtar", "-xOf", pkg, ".PKGINFO"], text=True)
    package = {}
    for line in raw.splitlines():
        if line and not line.startswith("#"):
            key, value = line.split(" = ", 1)
            # repo-add ignores horizontal whitespace following the '=' delimiter.
            package.setdefault(key, []).append(value.lstrip(" \t"))
    for tag, key in (
        ("%NAME%", "pkgname"),
        ("%BASE%", "pkgbase"),
        ("%VERSION%", "pkgver"),
        ("%ARCH%", "arch"),
        ("%DEPENDS%", "depend"),
        ("%ISIZE%", "size"),
        ("%BUILDDATE%", "builddate"),
        ("%PACKAGER%", "packager"),
    ):
        require(desc.get(tag) == package.get(key), f"{pkg.name}: {tag} differs from .PKGINFO")


def installed_paths(listing):
    # The pinned obs-build Build::Arch::queryfiles includes control files;
    # these and the spelling of tar's root do not create installed paths.
    control = {"", ".", ".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL", ".CHANGELOG"}
    return {name.removeprefix("./") for name in listing} - control


def semantics(directory, database, files):
    require(database.keys() == files.keys(), "db and files index different packages")
    result = {}
    for key, entry in database.items():
        desc = entry["desc"]
        indexed_files = files[key]["files"]
        require(desc == files[key]["desc"], f"{key}: db and files metadata differ")
        require(indexed_files.keys() == {"%FILES%"}, f"{key}: invalid files section")
        listing = indexed_files["%FILES%"]
        require(len(set(listing)) == len(listing), f"{key}: duplicate indexed file")
        filename = single(desc, "%FILENAME%")
        pkg = directory / filename
        require(pkg.parent == directory, f"{key}: invalid indexed filename")
        check_pkginfo(pkg, desc)
        signature = pkg.with_name(pkg.name + ".sig").read_bytes()
        require(
            signature and signature == base64.b64decode(single(desc, "%PGPSIG%"), validate=True),
            f"{key}: embedded signature does not match detached signature",
        )
        require(pkg.stat().st_size == int(single(desc, "%CSIZE%")), f"{key}: bad size")
        for tag, digest in (("%SHA256SUM%", hashlib.sha256), ("%MD5SUM%", hashlib.md5)):
            with pkg.open("rb") as payload:
                require(
                    single(desc, tag) == hashlib.file_digest(payload, digest).hexdigest(),
                    f"{key}: bad {tag}",
                )
        # These fields reflect separately built and signed archives, not a
        # metadata contract between builds. Byte relationships were checked above.
        for tag in (
            "%CSIZE%", "%ISIZE%", "%SHA256SUM%", "%MD5SUM%", "%PGPSIG%",
            "%BUILDDATE%", "%PACKAGER%",
        ):
            desc.pop(tag, None)
        name = single(desc, "%NAME%")
        require(name not in result, f"{key}: duplicate package name")
        installed = installed_paths(listing)
        archive_paths = subprocess.check_output(["bsdtar", "-tf", pkg], text=True).splitlines()
        require(installed == installed_paths(archive_paths), f"{key}: bad installed file list")
        result[name] = {"desc": desc, "files": sorted(installed)}
    require(
        result.keys() == {"obsr-app", "obsr-lib", "obsr-data"},
        "expected app and both split outputs in the same architecture index",
    )
    require(single(result["obsr-data"]["desc"], "%ARCH%") == "any", "bad split architecture")
    require(
        result["obsr-app"]["desc"].get("%DEPENDS%") == ["obsr-lib", "obsr-data"],
        "app index omitted its runtime dependencies",
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["list", "compare"])
    parser.add_argument("repository")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    database = archive(args.directory / f"{args.repository}.db", {"desc"})
    if args.mode == "list":
        for entry in database.values():
            print(single(entry["desc"], "%FILENAME%"))
        return
    check_aliases(args.directory, args.repository)
    files = archive(args.directory / f"{args.repository}.files", {"desc", "files"})
    print(json.dumps(semantics(args.directory, database, files), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
