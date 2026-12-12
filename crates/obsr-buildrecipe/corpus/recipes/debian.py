"""Fetch verified Debian sources without unpacking trees or running recipes."""

from dataclasses import dataclass
from gzip import GzipFile
from io import BytesIO
from lzma import LZMAFile
from pathlib import PurePosixPath
import re
from urllib.parse import quote

from common import (
    Cache, Excluded, LimitedReader, Recipe, RECIPE_LIMIT, download, parallel, read_bytes,
    tar_members,
)


@dataclass(frozen=True)
class File:
    name: str
    size: int
    digest: str


def paragraphs(stream):
    entry = {}
    key = None
    for raw in stream:
        line = raw.rstrip(b"\n")
        if not line:
            if entry:
                yield entry
                entry = {}
            key = None
        elif line.startswith((b" ", b"\t")):
            if key == b"Checksums-Sha256":
                entry[key].append(line)
        else:
            key, value = line.split(b":", 1)
            entry[key] = [] if key == b"Checksums-Sha256" else value.strip()
    if entry:
        yield entry


def collect(settings, cache: Cache, limit, controls):
    snapshot = settings["snapshot"]
    packages = []
    for component, digest in settings["sources_sha256"].items():
        url = f"{snapshot}/dists/{settings['suite']}/{component}/source/Sources.xz"
        with download([url], 32 << 20, digest=digest) as compressed, LZMAFile(compressed) as stream:
            for entry in paragraphs(LimitedReader(stream, 256 << 20, url)):
                package = entry[b"Package"].decode("ascii")
                version = entry[b"Version"].decode("ascii")
                directory = entry[b"Directory"].decode("ascii")
                files = []
                for row in entry[b"Checksums-Sha256"]:
                    checksum, size, name = row.decode("ascii").split()
                    if not re.fullmatch(r"[0-9a-f]{64}", checksum) or "/" in name:
                        raise ValueError(f"{url}: invalid checksum row for {package}")
                    files.append(File(name, int(size), checksum))
                dsc, = (f for f in files if f.name.endswith(".dsc"))
                identity = f"{component}/{package}/{version}"
                packages.append((identity, version, directory, dsc, files, entry[b"Format"]))

    def fetch(row):
        identity, version, directory, dsc, files, source_format = row
        suffix = quote(f"{directory}/{dsc.name}")
        source = f"{snapshot}/{suffix}"
        if not controls:
            path, reason = cache.resolve(
                dsc.digest,
                lambda: read_bytes(
                    f"{settings['mirror']}/{suffix}", RECIPE_LIMIT,
                    fallback=source, digest=dsc.digest, size=dsc.size,
                ),
                digest=dsc.digest,
            )
            return Recipe(identity, "source.dsc", path, source, version, reason)

        def extract():
            def fetch_file(file):
                suffix = quote(f"{directory}/{file.name}")
                return download(
                    [f"{settings['mirror']}/{suffix}", f"{snapshot}/{suffix}"],
                    settings["max_archive_bytes"], digest=file.digest, size=file.size,
                )

            return extract_control(files, source_format, fetch_file, settings["max_unpacked_bytes"])

        cache_key = f"control-v1:{dsc.digest}:{settings['max_archive_bytes']}:{settings['max_unpacked_bytes']}"
        try:
            path, reason = cache.resolve(cache_key, extract)
        except ValueError as error:
            raise ValueError(f"{source}: {error}") from error
        return Recipe(identity, "debian/control", path, source, version, reason)

    return parallel(fetch, sorted(packages, key=lambda row: row[0])[:limit])


def extract_control(files, source_format, fetch_file, max_unpacked):
    tars = [f for f in files if re.search(r"\.tar\.(gz|bz2|xz)$", f.name)]
    if source_format == b"3.0 (quilt)":
        debian_tar, = (f for f in tars if ".debian.tar." in f.name)
        return control_from_tar(debian_tar, fetch_file, max_unpacked, native=False)
    if source_format not in (b"3.0 (native)", b"1.0"):
        raise ValueError(f"unsupported source format {source_format.decode('ascii')}")
    archive, = tars
    diff = next((f for f in files if f.name.endswith(".diff.gz")), None)
    if diff is None:
        return control_from_tar(archive, fetch_file, max_unpacked, native=True)

    with fetch_file(diff) as compressed, GzipFile(fileobj=compressed) as stream:
        patch = find_control_patch(LimitedReader(stream, max_unpacked, diff.name))
    if patch is not None and patch.startswith(b"@@ -0,0 "):
        return apply_control_patch(b"", patch)
    original = control_from_tar(
        archive, fetch_file, max_unpacked, native=True, required=patch is not None,
    )
    return apply_control_patch(original, patch) if patch is not None else original


def control_from_tar(file, fetch_file, max_unpacked, native, *, required=False):
    with fetch_file(file) as compressed, tar_members(compressed, file.name, max_unpacked) as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            parts = path.parts
            if parts == ("debian", "control") or (
                native and len(parts) == 3 and parts[0] not in ("/", "..")
                and parts[1:] == ("debian", "control")
            ):
                if not member.isfile():
                    # Some packages ship a symlink; report it rather than follow it.
                    raise Excluded(f"debian/control in {file.name} is not a regular file")
                if member.size > RECIPE_LIMIT:
                    raise Excluded(f"debian/control exceeds {RECIPE_LIMIT} bytes")
                return archive.extractfile(member).read()
    if required:
        raise ValueError(f"debian/control diff has no original in {file.name}")
    raise Excluded(f"debian/control absent from {file.name}")


HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def find_control_patch(stream):
    """Keep only the unified diff for debian/control, not any paths from it."""
    found = False
    old_count = new_count = 0
    size = 0
    lines = []
    for line in stream:
        if old_count or new_count:
            indicator = line[:1]
            if indicator == b" ":
                old_count -= 1
                new_count -= 1
            elif indicator == b"-":
                old_count -= 1
            elif indicator == b"+":
                new_count -= 1
            elif indicator != b"\\":
                raise ValueError("truncated hunk in Debian source diff")
            if min(old_count, new_count) < 0:
                raise ValueError("invalid hunk lengths in Debian source diff")
        elif match := HUNK.match(line):
            old_count, new_count = (int(n or 1) for n in match.groups()[1:])
        elif line.startswith(b"--- "):
            if found:
                break
            new = next(stream, b"")
            if not new.startswith(b"+++ "):
                raise ValueError("invalid file header in Debian source diff")
            path = new[4:].split(None, 1)[0]
            found = path == b"debian/control" or path.endswith(b"/debian/control")
            continue
        elif not line.startswith(b"\\ No newline"):
            if found:
                break
            continue
        if found:
            size += len(line)
            if size > 4 * RECIPE_LIMIT:
                raise Excluded("debian/control diff exceeds patch size limit")
            lines.append(line)
    if old_count or new_count:
        raise ValueError("truncated hunk in Debian source diff")
    return b"".join(lines) if found else None


def apply_control_patch(original, patch):
    before = BytesIO(original).readlines()
    result = []
    position = 0
    lines = iter(BytesIO(patch).readlines())
    header = next(lines, b"")
    while header:
        match = HUNK.match(header)
        if match is None:
            raise ValueError(f"invalid debian/control hunk: {header[:100]!r}")
        start, old_count, new_count = (int(n or 1) for n in match.groups())
        start -= old_count != 0
        if not position <= start <= len(before):
            raise ValueError("debian/control hunk offset does not match original")
        result.extend(before[position:start])
        position = start
        line = next(lines, b"")
        while old_count or new_count:
            indicator, text = line[:1], line[1:]
            line = next(lines, b"")
            if line.startswith(b"\\ No newline"):
                text = text.removesuffix(b"\n")
                line = next(lines, b"")
            if indicator not in (b" ", b"+", b"-"):
                raise ValueError("truncated debian/control hunk")
            if indicator != b"+":
                if not old_count or position == len(before) or before[position] != text:
                    raise ValueError("debian/control hunk does not match original")
                position += 1
                old_count -= 1
            if indicator != b"-":
                if not new_count:
                    raise ValueError("invalid debian/control hunk length")
                result.append(text)
                new_count -= 1
        header = line
    result.extend(before[position:])
    data = b"".join(result)
    if len(data) > RECIPE_LIMIT:
        raise Excluded(f"debian/control exceeds {RECIPE_LIMIT} bytes")
    return data
