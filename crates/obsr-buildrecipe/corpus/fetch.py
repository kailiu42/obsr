"""Emit prjconf case paths or a locked shard of rolling spec NDJSON requests."""

from argparse import ArgumentParser
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from errno import EEXIST, ENOTEMPTY
from fnmatch import fnmatchcase
from functools import partial
from hashlib import file_digest, md5, sha256
from itertools import islice
import json
from pathlib import Path, PurePosixPath
import re
from subprocess import check_output, run
import tarfile
from tempfile import TemporaryDirectory
import tomllib
from xml.etree import ElementTree
from urllib.parse import quote

here = Path(__file__).resolve().parent
API = "https://api.opensuse.org/public/source"
USER_AGENT = "obsr-buildrecipe-corpus/1.0"
INCLUDE_BYTES = 100_000  # OBS rpm_includecallback
XML_BYTES = 32 * 1024 * 1024
CONFIG_BYTES = 1024 * 1024
ARCHIVE_BYTES = 128 * 1024 * 1024
DOWNLOAD_JOBS = 4
INCLUDE_USE = re.compile(rb"%include\b|%\{?load\b")
tag, commit = (here.parent / "oracle/OBS_BUILD_REF").read_text().split()
with (here / "manifest.toml").open("rb") as source:
    manifest = tomllib.load(source)


def git(path, *args):
    return check_output(["git", "-C", path, *args], text=True).strip()


def checkout(out):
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
            try:
                scratch.rename(dest)
            except OSError as error:
                # Another shard may have installed the checkout first.
                if error.errno not in (EEXIST, ENOTEMPTY):
                    raise
    if git(dest, "rev-parse", "HEAD") != commit or git(dest, "status", "--porcelain"):
        raise ValueError(f"invalid cached upstream checkout: {dest}")
    return dest


def download(url, dest, limit, *, large=False):
    time_limits = (
        ["--max-time", "1800", "--speed-limit", "10240", "--speed-time", "60"]
        if large else ["--max-time", "180"]
    )
    run(
        [
            "curl", "--disable", "--fail", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https",
            "--user-agent", USER_AGENT, "--retry", "6", "--retry-all-errors",
            "--connect-timeout", "10", *time_limits,
            "--max-filesize", str(max(1, limit)), "--output", dest, url,
        ],
        check=True,
    )
    if dest.stat().st_size > limit:
        raise ValueError(f"{url} exceeded {limit} bytes")


def digest(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def atomic_copy(url, dest, limit, verify=None, *, large=False):
    with TemporaryDirectory(dir=dest.parent) as temp:
        scratch = Path(temp) / "download"
        download(url, scratch, limit, large=large)
        if verify is not None:
            verify(scratch)
        scratch.replace(dest)


def snapshot(out, entry):
    checksum = entry["sha256"]
    if not re.fullmatch("[0-9a-f]{64}", checksum):
        raise ValueError(f"invalid sha256 {checksum!r}")
    cache = out / "snapshots"
    cache.mkdir(exist_ok=True)
    filename = cache / checksum

    def verify(path):
        if digest(path) != checksum:
            raise ValueError(f"sha256 mismatch for {path}")

    if not filename.is_file():
        project = quote(entry["project"], safe=":")
        revision = int(entry["revision"])
        url = f"{API}/{project}/_config?rev={revision}"
        atomic_copy(url, filename, CONFIG_BYTES, verify)
    else:
        verify(filename)
    return filename


def prjconf_cases(out, shard):
    upstream = checkout(out)
    inputs = {
        f"build:{name}": upstream / name
        for name in git(upstream, "ls-files", "--", "configs").splitlines()
        if fnmatchcase(name, manifest["upstream_configs"])
    }
    cases = {"upstream-" + filename.stem: [filename] for filename in inputs.values()}
    for entry in manifest["source"]:
        key = "obs:" + entry["id"]
        if key in inputs:
            raise ValueError(f"duplicate source {key}")
        inputs[key] = snapshot(out, entry)
    for project in manifest["project"]:
        case = "project-" + project["id"]
        if case in cases:
            raise ValueError(f"duplicate project {case}")
        cases[case] = [inputs[layer] for layer in project["layers"]]
    arches = json.dumps(manifest["arches"], ensure_ascii=True)

    for case, layers in sorted(cases.items()):
        if not in_shard(case, shard):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", case) or not layers:
            raise ValueError(f"empty or invalid case {case!r}")
        directory = out / "cases" / case
        directory.mkdir(parents=True, exist_ok=True)
        paths = [f"layer-{index}.conf" for index in range(len(layers) - 1)]
        for src, name in zip(layers, [*paths, "input.conf"], strict=True):
            (directory / name).write_bytes(src.read_bytes())
        (directory / "case.toml").write_text(
            f"arches = {arches}\nconfigs = {json.dumps(paths)}\nprobe_macros = true\n",
            encoding="utf-8",
        )
        print(directory)


def parse_shard(value):
    if not re.fullmatch(r"[1-9][0-9]*/[1-9][0-9]*", value):
        raise ValueError("expected a one-based INDEX/TOTAL shard")
    index, total = map(int, value.split("/"))
    if index > total:
        raise ValueError("shard index exceeds total")
    return index, total


def in_shard(key, shard):
    index, total = shard
    return total == 1 or 1 + int.from_bytes(sha256(key.encode()).digest()[:8], "big") % total == index


def encode(data):
    return b64encode(data).decode("ascii")


def emit(value, stream=None):
    print(json.dumps(value, separators=(",", ":")), file=stream)


def source_digest(value):
    if not re.fullmatch(r"[0-9a-f]{32}", value):
        raise ValueError(f"invalid OBS digest {value!r}")
    return value


def xml(path, tag):
    root = ElementTree.parse(path).getroot()
    if root.tag != tag:
        raise ValueError(f"unexpected XML root {root.tag!r} in {path} (expected {tag})")
    return root


def factory_sources(path):
    packages = {}
    empty = []
    seen = set()
    for info in xml(path, "sourceinfolist").findall("sourceinfo"):
        name = info.attrib["package"]
        if name in seen:
            raise ValueError(f"duplicate Factory package {name!r}")
        seen.add(name)
        package, separator, flavor = name.rpartition(":")
        if not separator or package in ("_product", "_patchinfo"):
            package, flavor = name, ""
        revision = info.get("srcmd5")
        error = info.findtext("error")
        if error == "no source uploaded":
            empty.append(name)
            continue
        if revision is None:
            raise ValueError(f"Factory {name!r} has no srcmd5: {error}")
        packages.setdefault((package, source_digest(revision)), {})[flavor] = info.findtext("filename")
    if not packages:
        raise ValueError("Factory source snapshot is empty")
    return packages, empty


def factory_files(project, cache, key):
    package, revision = key
    package_url = f"{project}/{quote(package, safe='')}"
    entries_url = f"{package_url}?rev={revision}&expand=1"
    directory = cache / revision
    directory.mkdir(exist_ok=True)
    listing = directory / "files.xml"

    def checked_listing(path):
        root = xml(path, "directory")
        if root.get("srcmd5") != revision or root.find(".//error") is not None:
            raise ValueError(f"invalid Factory source directory from {entries_url}")
        return root

    if not listing.exists():
        atomic_copy(entries_url, listing, XML_BYTES, checked_listing)
    entries = {}
    for entry in checked_listing(listing).findall("entry"):
        name = entry.attrib["name"]
        size = int(entry.attrib["size"])
        if name in entries or size < 0:
            raise ValueError(f"malformed Factory source entry {package!r}/{name!r}")
        entries[name] = source_digest(entry.attrib["md5"]), size

    def read_file(name):
        checksum, size = entries[name]
        dest = directory / checksum
        url = f"{package_url}/{quote(name, safe='')}?rev={revision}&expand=1"

        def verified_bytes(path):
            if path.stat().st_size != size:
                raise ValueError(f"size mismatch for {url}")
            data = path.read_bytes()
            if md5(data, usedforsecurity=False).hexdigest() != checksum:
                raise ValueError(f"content does not match the OBS revision for {url}")
            return data

        if not dest.exists():
            with TemporaryDirectory(dir=directory) as temp:
                scratch = Path(temp) / "download"
                download(url, scratch, size)
                data = verified_bytes(scratch)
                scratch.replace(dest)
                return data
        return verified_bytes(dest)

    specs = {name: read_file(name) for name in sorted(entries) if name.endswith(".spec")}
    includes = {}
    include_sizes = {}
    if any(INCLUDE_USE.search(data) for data in specs.values()):
        include_sizes = {name: size for name, (_, size) in sorted(entries.items())}
        includes = {
            name: encode(specs[name] if name in specs else read_file(name))
            for name, size in include_sizes.items() if size <= INCLUDE_BYTES
        }
    return specs, includes, include_sizes


def factory_cases(project, cache, selected, workers):
    fetch = partial(factory_files, project, cache)
    workers = min(DOWNLOAD_JOBS, workers)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        # Bound both in-flight downloads and completed package payloads retained in memory.
        keys = iter(sorted(selected))
        while group := list(islice(keys, workers)):
            for key, (specs, includes, sizes) in zip(group, executor.map(fetch, group), strict=True):
                package, _ = key
                flavors = selected[key]
                if "" in flavors:
                    for name, data in specs.items():
                        yield package, "", name, data, includes, sizes
                for flavor, name in sorted(flavors.items()):
                    if not flavor:
                        continue
                    if name and name.endswith(".spec"):
                        if name not in specs:
                            raise ValueError(f"Factory {package}:{flavor} selected missing spec {name!r}")
                        yield package, flavor, name, specs[name], includes, sizes
                    elif not name:
                        # There is no selected recipe in this configuration. Still exercise
                        # every available spec with this flavor's macro context.
                        for alternate, data in specs.items():
                            yield package, flavor, alternate, data, includes, sizes


def rawhide_snapshot(lookaside, cache, scratch):
    index = scratch / "rawhide-index"
    download(lookaside, index, XML_BYTES)
    names = re.findall(rb'href="(rpm-specs-[0-9]{8}\.tar\.xz)"', index.read_bytes())
    if not names:
        raise ValueError(f"no dated Rawhide spec tarball in {lookaside}")
    name = max(names).decode("ascii")
    archive = cache / name
    if not archive.exists():
        atomic_copy(lookaside + name, archive, ARCHIVE_BYTES, large=True)
    return archive, {"url": lookaside + name, "sha256": digest(archive)}


def rawhide_cases(archive, shard):
    seen = set()
    with tarfile.open(archive, "r|xz") as source:
        for entry in source:
            if not entry.name.endswith(".spec"):
                continue
            name = PurePosixPath(entry.name)
            if name.is_absolute() or ".." in name.parts or not entry.isfile():
                raise ValueError(f"invalid Rawhide spec archive member {entry.name!r}")
            if name in seen:
                raise ValueError(f"duplicate Rawhide spec {entry.name!r}")
            seen.add(name)
            if in_shard(f"rawhide:{name}", shard):
                with source.extractfile(entry) as stream:
                    yield name.stem, "", str(name), stream.read(), {}, {}
    if not seen:
        raise ValueError("Rawhide archive contains no specs")


def spec_cases(out, shard, jobs, lock_path, config_sets):
    spec = manifest["spec"]
    upstream = checkout(out)
    factory_project = f"{API}/{quote(spec['factory_project'], safe=':')}"
    obs_sources = {entry["id"]: entry for entry in manifest["source"]}
    factory_cache = out / "factory"
    factory_cache.mkdir(exist_ok=True)
    lock = {"obs_build": commit, "shard": f"{shard[0]}/{shard[1]}", "configs": {}, "matrix": {}}
    counts = {"factory": 0, "rawhide": 0}
    with TemporaryDirectory(dir=out) as temp:
        scratch = Path(temp)
        listing = scratch / "factory-sourceinfo.xml"
        listing_url = f"{factory_project}?view=info"
        download(listing_url, listing, XML_BYTES, large=True)
        packages, empty = factory_sources(listing)
        lock["factory"] = {
            "url": listing_url,
            "sha256": digest(listing),
            "packages": {
                f"{package}:{revision}": sorted(flavors.items())
                for (package, revision), flavors in sorted(packages.items())
            },
            "empty_packages": sorted(empty),
        }
        selected = {
            key: flavors for key, flavors in packages.items()
            if in_shard(f"factory:{key[0]}", shard)
        }

        factory_config = scratch / "factory.conf"
        config_url = f"{factory_project}/_config"
        download(config_url, factory_config, CONFIG_BYTES)
        lock["configs"]["rolling:factory"] = {"url": config_url, "sha256": digest(factory_config)}
        layers = {"rolling:factory": encode(factory_config.read_bytes())}
        matrix = {"factory": [], "rawhide": []}
        for row in spec["matrix"]:
            for layer in row["layers"]:
                if layer in layers:
                    continue
                origin, name = layer.split(":", 1)
                if origin == "obs":
                    entry = obs_sources[name]
                    data = snapshot(out, entry).read_bytes()
                    lock["configs"][layer] = {
                        "project": entry["project"], "revision": entry["revision"],
                        "sha256": entry["sha256"],
                    }
                elif origin == "build":
                    data = (upstream / name).read_bytes()
                    if re.fullmatch(rb"\S*", data.strip()):
                        raise ValueError(f"{layer} contains a filename or is empty, not a config")
                    lock["configs"][layer] = {"path": name, "sha256": sha256(data).hexdigest()}
                else:
                    raise ValueError(f"unknown spec config layer {layer!r}")
                layers[layer] = encode(data)
            arches = row["arches"]
            matrix[row["source"]].append({
                "config_set": row["id"],
                "arches": arches,
                "profiles": ["backend"],
                "timeout_seconds": min(600, 60 + 30 * len(arches)),
            })
            lock["matrix"][row["id"]] = row

        def emit_config_sets(stream):
            for row in spec["matrix"]:
                emit({
                    "config_set": row["id"],
                    "configs": [layers[layer] for layer in row["layers"]],
                }, stream)

        if config_sets is None:
            emit_config_sets(None)
        else:
            with config_sets.open("w", encoding="utf-8") as stream:
                emit_config_sets(stream)

        archive, lock["rawhide"] = rawhide_snapshot(spec["rawhide_lookaside"], out, scratch)
        sources = {
            "factory": factory_cases(factory_project, factory_cache, selected, jobs),
            "rawhide": rawhide_cases(archive, shard),
        }
        for source, cases in sources.items():
            for package, flavor, name, data, includes, sizes in cases:
                record = {"input": encode(data), "recipe_name": PurePosixPath(name).name}
                if source == "factory":
                    record["obspackage"] = package
                if flavor:
                    record["buildflavor"] = flavor
                if sizes:
                    record.update(includes=includes, include_sizes=sizes)
                for request in matrix[source]:
                    case = ":".join(
                        quote(part, safe="") for part in (request["config_set"], package, name, flavor)
                    )
                    emit({**record, "id": case, **request})
                    counts[source] += 1
    if shard[1] == 1 and not all(counts.values()):
        raise ValueError(f"missing spec cases from a source: {counts}")
    lock["cases"] = counts
    lock_path.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=here.parents[2] / "target/recipe-corpus")
    parser.add_argument("--kind", choices=("prjconf", "spec"), default="prjconf")
    parser.add_argument("--shard", type=parse_shard, default=(1, 1), metavar="INDEX/TOTAL")
    parser.add_argument("--jobs", type=int, default=DOWNLOAD_JOBS)
    parser.add_argument("--lock", type=Path, help="write the spec snapshot lock to this path")
    parser.add_argument("--config-sets", type=Path, help="write batch prelude separately from requests")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out.resolve()
    if args.kind == "spec":
        spec_cases(out, args.shard, args.jobs, args.lock or out / "spec-lock.json", args.config_sets)
    else:
        prjconf_cases(out, args.shard)


if __name__ == "__main__":
    main()
