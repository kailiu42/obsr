#!/usr/bin/env python3
"""Check each live APT index against its target's independent build downloads."""

import argparse
import filecmp
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path


INDEXES = ("Packages", "Packages.gz", "Sources", "Sources.gz")
PACKAGES = {"obsr-app": "amd64", "obsr-lib": "amd64", "obsr-support": "all"}
PROJECT = "obsr-e2e:debian"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(paragraph):
    """Read Deb822 without field ordering and without dropping continuation lines."""
    record = {}
    key = None
    for line in paragraph.splitlines():
        if line.startswith((" ", "\t")):
            require(key is not None, "orphan Deb822 continuation")
            record[key] += "\n" + line[1:]
        else:
            tag, separator, value = line.partition(":")
            key = tag.lower()
            require(separator and key and key not in record, f"invalid field {line!r}")
            record[key] = value.lstrip()
    return record


def paragraphs(raw):
    return [fields(paragraph) for paragraph in raw.strip("\n").split("\n\n") if paragraph]


def checksum_rows(value):
    rows = {}
    for line in value.splitlines():
        if line:
            digest, length, filename = line.split()
            require(filename not in rows, f"duplicate checksum for {filename}")
            rows[filename] = (digest.lower(), int(length))
    require(rows, "empty checksum section")
    return rows


def check_bytes(path, algorithm, digest, length):
    require(path.stat().st_size == length, f"bad length for {path.name}")
    with path.open("rb") as data:
        require(hashlib.file_digest(data, algorithm).hexdigest() == digest, f"bad {algorithm} for {path.name}")


def check_signatures(directory):
    gnupg = directory / "gnupg"
    gnupg.mkdir(mode=0o700)
    env = {**os.environ, "GNUPGHOME": str(gnupg)}

    def fingerprint(filename):
        output = subprocess.check_output(
            ["gpg", "--batch", "--with-colons", "--show-keys", directory / filename],
            env=env,
            text=True,
        )
        rows = [line.split(":") for line in output.splitlines()]
        require(sum(row[0] == "pub" for row in rows) == 1, f"{filename}: expected a single primary key")
        return next(row[9] for row in rows if row[0] == "fpr")

    pinned = fingerprint("project.asc")
    require(fingerprint("Release.key") == pinned, "published key differs from authenticated project key")
    keyring = gnupg / "trusted.gpg"
    subprocess.run(
        ["gpg", "--batch", "--dearmor", "--output", keyring, directory / "project.asc"],
        env=env,
        check=True,
    )
    verify = ["gpgv", "--keyring", keyring]
    subprocess.run(verify + [directory / "Release.gpg", directory / "Release"], env=env, check=True)
    clear = directory / "InRelease.verified"
    subprocess.run(verify + ["--output", clear, directory / "InRelease"], env=env, check=True)
    # gpgv can include the LF separating the cleartext from the signature armor.
    raw = (directory / "Release").read_bytes()
    require(clear.read_bytes() in (raw, raw + b"\n"), "signed Release views differ")


def release(directory, side, *, report_description=False):
    record = fields((directory / "Release").read_text().rstrip("\n"))
    for tag, algorithm in (("md5sum", "md5"), ("sha1", "sha1"), ("sha256", "sha256")):
        rows = checksum_rows(record.pop(tag))
        require(rows.keys() == set(INDEXES), f"unexpected Release {tag} index set")
        for index, (digest, length) in rows.items():
            check_bytes(directory / index, algorithm, digest, length)
    for index in ("Packages", "Sources"):
        require(
            gzip.decompress((directory / (index + ".gz")).read_bytes()) == (directory / index).read_bytes(),
            f"{index} compressed and plain views differ",
        )
    origin = re.fullmatch(r"obs://[^/]+/(.+)", record.pop("origin"))
    require(origin and origin[1] == f"{PROJECT}/standard", "incorrect Release origin")
    require(record["archive"] == record["codename"] == "standard", "incorrect Release repository")
    require(record["label"] == PROJECT, "incorrect Release label")
    require(record.pop("date").strip(), "missing Release date")
    # The upstream publisher lists configured architectures only; OBSR
    # also advertises the architecture-independent packages in the flat
    # index. Both publish the same actual all/ packages, checked below.
    arches = record.pop("architectures").split()
    require(
        arches == (["amd64"] if side == "upstream" else ["all", "amd64"]),
        f"unexpected Release architectures: {arches!r}",
    )
    if side == "upstream":
        description = record.get("description")
        if report_description:
            print(f"Upstream signed Release Description: {json.dumps(description)}", file=sys.stderr)
        # The pinned OBS publisher appends the repository name to the project title.
        require(
            description == "Debian rebuild and publication (standard)",
            "unexpected upstream Release Description",
        )
        del record["description"]
    return record


def filename(value):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_~-]*", value), f"unsafe filename {value!r}")
    return value


def package_rows(directory):
    records = paragraphs((directory / "Packages").read_text())
    require(len(records) == len(PACKAGES), "unexpected number of package records")
    result = {}
    for record in records:
        package = record["package"]
        arch, separator, basename = record["filename"].removeprefix("./").partition("/")
        require(
            package not in result and arch == record["architecture"] == PACKAGES.get(package),
            f"wrong architecture or duplicate Packages entry: {package}",
        )
        prefix = f"{package}_{record['version']}"
        require(separator and filename(basename) == f"{prefix}_{arch}.deb", f"unexpected .deb path: {basename}")
        result[package] = (f"{arch}/{basename}", record)
    return result


def source_rows(directory, side):
    records = paragraphs((directory / "Sources").read_text())
    require(len(records) == len(PACKAGES), "unexpected number of source records")
    result = {}
    for record in records:
        package = record["package"]
        require(package in PACKAGES and package not in result, f"unexpected source {package}")
        # dpkg-scansources uses '.' for upstream's root-level publication.
        parent = record["directory"].removeprefix("./")
        expected = "." if side == "upstream" else "src"
        require(parent == expected, f"{package}: unexpected source directory {parent!r}")
        checksums = checksum_rows(record["checksums-sha256"])
        dsc = f"{package}_{record['version']}.dsc"
        require(dsc in checksums and len(checksums) > 1, f"{package}: incomplete source group")
        paths = {filename(name): f"{parent}/{name}".removeprefix("./") for name in checksums}
        result[package] = (paths, dsc, record)
    return result


def build_artifacts(directory):
    artifacts = {}
    for line in (directory / "build.tsv").read_text().splitlines():
        package, name = line.split("\t")
        require(package in PACKAGES, f"unexpected build package {package!r}")
        require(
            re.fullmatch(r"[A-Za-z0-9+_~-][A-Za-z0-9.+_~-]*", name),
            f"unsafe build filename {name!r}",
        )
        key = (package, name)
        require(key not in artifacts, f"{package}: duplicate build artifact {name}")
        artifacts[key] = directory / "build" / package / name
    return artifacts


def check_build(path, package, artifacts):
    built = artifacts.get((package, path.name))
    require(built is not None, f"{package}: missing build artifact {path.name}")
    require(filecmp.cmp(path, built, shallow=False), f"{path.name}: published bytes differ from the build")


def install_paths(path):
    data = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", path])
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        return {
            member.name.removeprefix("./"): (member.mode, member.type.decode(), member.linkname)
            for member in tar
            if member.name not in (".", "./")
        }


def binary_semantics(path, record):
    length = int(record.pop("size"))
    for tag, algorithm in (("sha256", "sha256"), ("md5sum", "md5"), ("sha1", "sha1"), ("sha512", "sha512")):
        # Only SHA256 is required by both publishers; validate all advertised digests.
        if tag == "sha256" or tag in record:
            check_bytes(path, algorithm, record.pop(tag), length)
    record.pop("filename")
    binary = fields(subprocess.check_output(["dpkg-deb", "--field", path], text=True).strip("\n"))
    require(binary == record, f"{path.name}: index metadata differs from control record")
    return {"control": record, "installed_paths": install_paths(path)}


def dsc_fields(path):
    text = path.read_text()
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----\n"):
        # Integrity comes from the signed Release/Sources chain. Parse the
        # original control record underneath any independent source signature.
        text = text.split("\n\n", 1)[1].split("\n-----BEGIN PGP SIGNATURE-----", 1)[0]
        text = "\n".join(line.removeprefix("- ") for line in text.splitlines())
    return fields(text.strip("\n"))


def source_semantics(directory, paths, dsc, record, package, artifacts):
    records = [record]
    control = dsc_fields(directory / paths[dsc])
    records.append(control)
    for fields_ in records:
        expected = paths.keys() if fields_ is record else paths.keys() - {dsc}
        for tag, algorithm in (
            ("checksums-sha256", "sha256"),
            ("checksums-sha1", "sha1"),
            ("files", "md5"),
            ("checksums-sha512", "sha512"),
        ):
            if tag not in fields_ and tag in {"checksums-sha1", "checksums-sha512"} and fields_ is control:
                continue
            if tag == "checksums-sha512" and tag not in fields_:
                continue
            rows = checksum_rows(fields_.pop(tag))
            require(rows.keys() == expected, f"{package}: incomplete {tag} source group")
            for name, (digest, length) in rows.items():
                check_bytes(directory / paths[name], algorithm, digest, length)
    for path in paths.values():
        check_build(directory / path, package, artifacts)
    record.pop("directory")
    require(control.pop("source") == record["package"], f"{dsc}: wrong source identity")
    # dpkg-scansources may synthesize Section/Priority from Package-List.
    # Retain the actual .dsc policy fields rather than comparing duplication.
    for tag, value in control.items():
        require(record.get(tag) == value, f"{dsc}: {tag} differs between source index and control")
    require(record.keys() - control.keys() <= {"package", "section", "priority"}, f"{dsc}: unexpected Sources fields")
    return {"control": control, "members": sorted(paths)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("list", "compare"))
    parser.add_argument("side", choices=("obsr", "upstream"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    directory = args.directory
    if args.command == "list":
        check_signatures(directory)
    release_fields = release(directory, args.side, report_description=args.command == "list")
    packages = package_rows(directory)
    sources = source_rows(directory, args.side)
    if args.command == "list":
        for path, _ in packages.values():
            print(path)
        for paths, _, _ in sources.values():
            print(*paths.values(), sep="\n")
        return

    artifacts = build_artifacts(directory)
    published = directory / "published"
    binary_records = {}
    for package, (path, record) in packages.items():
        check_build(published / path, package, artifacts)
        binary_records[package] = binary_semantics(published / path, record)
    source_records = {
        package: source_semantics(published, paths, dsc, record, package, artifacts)
        for package, (paths, dsc, record) in sources.items()
    }
    print(json.dumps(
        {"release": release_fields, "packages": binary_records, "sources": source_records},
        sort_keys=True,
        indent=2,
    ))


if __name__ == "__main__":
    main()
