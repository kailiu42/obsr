"""Shared fetching, sharding, and oracle case assembly for recipe corpora."""

from argparse import ArgumentParser
from bz2 import BZ2File
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from errno import EXDEV
from fcntl import LOCK_EX, flock
from gzip import GzipFile
from hashlib import sha256
from http.client import HTTPException
from io import BytesIO
from lzma import LZMAFile
from pathlib import Path
from random import Random, random
from tempfile import NamedTemporaryFile, TemporaryFile
from threading import Lock
from time import monotonic, sleep, time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib

HERE = Path(__file__).resolve().parents[1]
RECIPE_LIMIT = 1 << 20
WORKERS = 24
FAMILIES = ("debian-dsc", "debian-control", "arch", "alpine")


class Excluded(Exception):
    """An input exceeded a configured corpus size limit."""


class LimitedReader:
    def __init__(self, file, limit, label):
        self.file = file
        self.remaining = self.limit = limit
        self.label = label

    def account(self, data):
        self.remaining -= len(data)
        if self.remaining < 0:
            raise Excluded(f"{self.label} exceeds {self.limit} bytes")
        return data

    def read(self, size=-1):
        size = self.remaining + 1 if size < 0 else min(size, self.remaining + 1)
        return self.account(self.file.read(size))

    def __iter__(self):
        return self

    def __next__(self):
        data = self.account(self.file.readline(self.remaining + 1))
        if not data:
            raise StopIteration
        return data


class InvalidDownload(Exception):
    pass


class FetchDeadline(Exception):
    """Stop starting requests, but finish caching in-flight responses."""


deadline = None


def backoff(attempt):
    return min(600, 2 ** (attempt + 1) + random())


def retry_delay(headers, attempt):
    value = headers.get("Retry-After", "").strip()
    if value.isdecimal():
        return int(value)
    if value:
        try:
            return max(0, parsedate_to_datetime(value).timestamp() - time())
        except (ValueError, OverflowError):
            pass
    reset = headers.get("RateLimit-Reset", "")
    if reset.isdecimal() and int(reset) > time():
        return int(reset) - time()
    return backoff(attempt)


class HostThrottle:
    def __init__(self, interval=0, workers=WORKERS):
        self.lock = Lock()
        self.interval = interval
        self.workers = workers
        self.next_request = self.cooldown = 0
        self.requests = self.rejections = 0
        self.cooldown_seconds = 0

    def wait(self):
        while True:
            with self.lock:
                now = monotonic()
                start = max(now, self.next_request, self.cooldown)
                if deadline is not None and start >= deadline:
                    raise FetchDeadline
                if start == now:
                    self.next_request = now + self.interval
                    self.requests += 1
                    return
            # A different worker may extend the cooldown while we sleep.
            sleep(start - now)

    def pause(self, seconds, *, rejected=False):
        with self.lock:
            now = monotonic()
            self.rejections += rejected
            self.cooldown_seconds += max(0, now + seconds - max(now, self.cooldown))
            self.cooldown = max(self.cooldown, now + seconds)

    def observe(self, headers):
        remaining = headers.get("RateLimit-Remaining", "")
        reset = headers.get("RateLimit-Reset", "")
        if remaining.isdecimal() and int(remaining) <= self.workers and reset.isdecimal():
            self.pause(int(reset) - time())


throttles = defaultdict(HostThrottle)


def open_url(url):
    request = Request(url, headers={"User-Agent": "obsr-recipe-oracle"})
    return urlopen(request, timeout=15)


@contextmanager
def download(urls, limit, *, digest=None, size=None):
    if size is not None and size > limit:
        raise Excluded(f"{urls[-1]} exceeds {limit} bytes ({size} bytes)")
    failures = []
    with (BytesIO() if limit <= RECIPE_LIMIT else TemporaryFile()) as file:
        for url in urls:
            host = urlsplit(url).hostname
            throttle = throttles[host]
            attempt = rejections = 0
            while True:
                throttle.wait()
                file.seek(0)
                file.truncate()
                try:
                    checksum = sha256() if digest is not None else None
                    with open_url(url) as response:
                        throttle.observe(response.headers)
                        if response.headers.get_content_type() == "text/html":
                            raise InvalidDownload("unexpected HTML response")
                        while chunk := response.read(65536):
                            if file.tell() + len(chunk) > limit:
                                if digest is not None:
                                    raise InvalidDownload(f"response exceeds {limit} bytes")
                                raise Excluded(f"{url} exceeds {limit} bytes")
                            if checksum is not None:
                                checksum.update(chunk)
                            file.write(chunk)
                    if size is not None and file.tell() != size:
                        raise InvalidDownload(f"size mismatch: expected {size}, got {file.tell()}")
                    if checksum is not None and checksum.hexdigest() != digest:
                        raise InvalidDownload(f"SHA-256 mismatch: expected {digest}, got {checksum.hexdigest()}")
                except (HTTPError, OSError, HTTPException, InvalidDownload) as error:
                    if isinstance(error, HTTPError):
                        error.close()
                        if error.code == 429:
                            throttle.pause(retry_delay(error.headers, rejections), rejected=True)
                            rejections += 1
                            if rejections < 8:
                                continue
                        transient = error.code >= 500
                    else:
                        transient = not isinstance(error, InvalidDownload)
                    reason = error.reason if isinstance(error, URLError) else error
                    if host == "gitlab.archlinux.org" and isinstance(reason, TimeoutError):
                        print(f"{url}: attempt {attempt + 1}/5 timed out: {reason}", file=sys.stderr)
                        if attempt < 4:
                            sleep(backoff(attempt))
                            attempt += 1
                            continue
                    elif transient and attempt < 2:
                        sleep(2**attempt)
                        attempt += 1
                        continue
                    failures.append(f"{url}: {error}")
                    break
                file.seek(0)
                yield file
                return
    raise ValueError("; ".join(failures))


def read_bytes(url, limit, *, fallback=None, digest=None, size=None):
    with download([url, fallback] if fallback else [url], limit, digest=digest, size=size) as file:
        return file.read()


@contextmanager
def tar_members(file, name, max_unpacked):
    opener = {".gz": lambda file: GzipFile(fileobj=file), ".xz": LZMAFile, ".bz2": BZ2File}
    # The codeload URL ends in its pinned commit, not an extension.
    decompress = opener[Path(name).suffix] if Path(name).suffix in opener else opener[".gz"]
    with decompress(file) as stream, tarfile.open(
        fileobj=LimitedReader(stream, max_unpacked, f"decompressed {name}"), mode="r|",
    ) as archive:
        yield archive


@contextmanager
def tar_stream(url, max_download, max_unpacked, *, sample=False):
    if sample:
        # A smoke sample needs only the prefix through the last selected member.
        with open_url(url) as file, tar_members(
            LimitedReader(file, max_download, url), url, max_unpacked,
        ) as archive:
            yield archive
        return
    with download([url], max_download) as file, tar_members(file, url, max_unpacked) as archive:
        yield archive


def digest_of(text):
    return sha256(text.encode()).hexdigest()


class Cache:
    """Recipe bytes by content digest; immutable source identifiers point to blobs."""

    def __init__(self, root):
        self.blobs = root / "blobs"
        self.refs = root / "refs"
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.refs.mkdir(exist_ok=True)

    @staticmethod
    def put(path, data):
        with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
            scratch = Path(temporary.name)
            try:
                temporary.write(data)
                temporary.close()
                scratch.replace(path)
            finally:
                scratch.unlink(missing_ok=True)

    def blob(self, digest):
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"invalid cache digest: {digest!r}")
        path = self.blobs / digest
        if not path.is_file():
            return None
        if sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"corrupt cached recipe {path}")
        return path

    def store(self, data):
        digest = sha256(data).hexdigest()
        path = self.blobs / digest
        if not path.exists():
            self.put(path, data)
        return path

    def index(self, key):
        path = self.refs / digest_of(key)
        return json.loads(path.read_bytes()) if path.is_file() else None

    def write_index(self, key, row):
        self.put(self.refs / digest_of(key), json.dumps(row).encode())

    def resolve(self, key, load, *, digest=None):
        if digest is not None:
            if path := self.blob(digest):
                return path, None
        if row := self.index(key):
            checksum, reason = row
            if reason:
                return None, reason
            if path := self.blob(checksum):
                return path, None
            raise ValueError(f"missing cached recipe {checksum} for {key}")
        try:
            data = load()
        except Excluded as error:
            self.write_index(key, [None, str(error)])
            return None, str(error)
        path = self.store(data)
        if digest is None:
            self.write_index(key, [path.name, None])
        return path, None


@dataclass(frozen=True)
class Recipe:
    identity: str
    filename: str
    blob: Path | None
    source: str
    version: str | None = None
    reason: str | None = None


def parallel(fetch, rows, workers=WORKERS):
    with ThreadPoolExecutor(max_workers=workers) as pool:
        result = []
        # Keep the work that must drain after a failed download bounded.
        batch = workers * 8
        for i in range(0, len(rows), batch):
            pending = [pool.submit(fetch, row) for row in rows[i:i + batch]]
            expired = False
            for future in pending:
                try:
                    result.append(future.result())
                except FetchDeadline:
                    # Inspect the whole batch: a real failure takes precedence.
                    expired = True
            if expired:
                print(f"cached {len(result)}/{len(rows)}", file=sys.stderr)
                raise FetchDeadline
        return result


def collect(family, manifest, cache, limit):
    with (cache.refs.parent / ".fetch.lock").open("a") as lock:
        flock(lock, LOCK_EX)
        return collect_locked(family, manifest, cache, limit)


def collect_locked(family, manifest, cache, limit):
    if family.startswith("debian-"):
        import debian

        section = manifest["debian"]
        rows = debian.collect(section, cache, limit, controls=family == "debian-control")
    elif family == "arch":
        import arch

        section = manifest[family]
        host = urlsplit(section["packaging"]).hostname
        throttle = HostThrottle(60 / section["requests_per_minute"], section["workers"])
        throttles[host] = throttle
        # Carry a server-imposed pause across bounded fetch invocations.
        pause = cache.refs.parent / ".retry-at"
        if pause.exists():
            throttle.pause(float(pause.read_text()) - time())
        try:
            rows = arch.collect(section, cache, limit)
        finally:
            remaining = throttle.cooldown - monotonic()
            if remaining > 0:
                cache.put(pause, str(time() + remaining).encode())
            else:
                pause.unlink(missing_ok=True)
            print(f"{host}: requests={throttle.requests} 429={throttle.rejections} "
                  f"cooldown={throttle.cooldown_seconds:.1f}s", file=sys.stderr)
    else:
        import alpine

        section = manifest[family]
        rows = alpine.collect(section, cache, limit)
    if not rows or len(rows) != len({row.identity for row in rows}):
        raise ValueError(f"{family}: empty corpus or duplicate recipe IDs")
    return section, rows


def debian_config(config, cache):
    with (HERE / "manifest.toml").open("rb") as file:
        manifest = tomllib.load(file)
    source, = (entry for entry in manifest["source"] if entry["id"] == config)
    project, revision = quote(source["project"], safe=":"), source["revision"]
    url = f"https://api.opensuse.org/public/source/{project}/_config?rev={revision}"
    digest = source["sha256"]
    if path := cache.blob(digest):
        return path
    return cache.store(read_bytes(url, RECIPE_LIMIT, digest=digest))


def name_for(family, identity):
    name = re.sub(r"[^a-zA-Z0-9_.-]", "-", identity)[:96]
    return f"{family}-{name}-{digest_of(identity)[:16]}"


def shard_for(identity, count):
    return int(digest_of(identity)[:16], 16) % count


def toml_literal(value):
    # JSON basic strings otherwise share TOML's escapes; do not emit surrogate pairs.
    return json.dumps(value, ensure_ascii=False).replace("\x7f", r"\u007F")


def import_blob(blob, destination):
    try:
        destination.hardlink_to(blob)
    except OSError as error:
        if error.errno != EXDEV:
            raise
        shutil.copyfile(blob, destination)


def make_batches(dest, family, arches, section, rows, config=None, default_profile_only=False):
    profiles = section["profiles"] if config and not default_profile_only else [""]
    shards = defaultdict(list)
    for row in rows:
        if row.blob is not None:
            shards[shard_for(row.identity, section["shards"])].append(row)
    for profile in profiles:
        profile_id = profile.replace(" ", "-") or "default"
        for shard, recipes in sorted(shards.items()):
            suffix = f"-{profile_id}" if config else ""
            case = dest / f"{family}-{shard:03d}{suffix}"
            case.mkdir(parents=True)
            paths, ids = [], []
            for row in recipes:
                key = name_for(family, row.identity)
                # The file name selects the type through Build::recipe2buildtype.
                name = f"{key}/{row.filename}"
                link = case / name
                link.parent.mkdir(parents=True)
                import_blob(row.blob, link)
                paths.append(name)
                ids.append(f"{key}{suffix}")

            configs = []
            if config:
                configs.append("debian.conf")
                import_blob(config, case / "debian.conf")
                if profile:
                    configs.append("profiles.conf")
                    (case / "profiles.conf").write_text(
                        f"Macros:\n%deb_build_profiles {profile}\n:Macros\n", encoding="ascii",
                    )
            (case / "case.toml").write_text(
                f"arches = {toml_literal(arches)}\nrecipes = {toml_literal(paths)}\n"
                f"configs = {toml_literal(configs)}\n",
                encoding="utf-8",
            )
            (case / "recipe-ids.json").write_text(json.dumps(ids), encoding="ascii")
            yield case, recipes


def canonical_text(value):
    # Oracle byte strings can be non-UTF-8; the version case protocol uses TOML strings.
    if not isinstance(value, list):
        return ""
    try:
        return bytes(value).decode("utf-8")
    except UnicodeDecodeError:
        return ""


def add_versions(document, recipes, groups):
    rejected = 0
    for arch in document.values():
        for entry, row in zip(arch["recipes"], recipes, strict=True):
            recipe = entry.get("result")
            if not isinstance(recipe, dict):
                rejected += 1
                continue
            name = canonical_text(recipe.get("name"))
            version = canonical_text(recipe.get("version"))
            release = canonical_text(recipe.get("release"))
            if name and version:
                groups[name].add(f"{version}-{release}" if release else version)
                if row.version:
                    groups[name].add(row.version)
            for dep in recipe.get("deps", []):
                for term in canonical_text(dep).split(" | "):
                    match = re.fullmatch(r"!?([^<>=~!\s]+)\s*(?:[<>=~]+)\s*(\S+)", term)
                    if match:
                        groups[match[1].removeprefix("-")].add(match[2])
    return rejected


def make_version_batches(root, manifest, cache_dir, rust_bin, limit, report):
    settings = manifest["versions"]
    rng = Random(settings["seed"])
    shards = defaultdict(list)
    for binarytype, family in (("deb", "debian-dsc"), ("arch", "arch"), ("apk", "alpine")):
        cache = Cache(cache_dir / family)
        section, rows = collect(family, manifest, cache, limit)
        describe(report, family, rows, limit)
        config = debian_config(section["config"], cache) if family == "debian-dsc" else None
        groups = defaultdict(set)
        rejected = 0
        for case, recipes in make_batches(
            root / "version-inputs", family, manifest["arches"], section, rows, config,
            default_profile_only=True,
        ):
            raw = subprocess.check_output([rust_bin, "recipe", case], timeout=120)
            rejected += add_versions(json.loads(raw)["result"], recipes, groups)

        pairs = set()
        observed = set()
        for versions in groups.values():
            ordered = sorted(versions)
            observed.update(ordered)
            pairs.update(zip(ordered, ordered[1:]))
        if not observed:
            raise ValueError(f"{family}: could not extract any versions from parsed recipes")
        pool = sorted(observed)
        for _ in range(settings["random_pairs_per_type"] if limit is None else limit):
            pairs.add((rng.choice(pool), rng.choice(pool)))
        pairs.update((right, left) for left, right in sorted(pairs))
        for left, right in sorted(pairs):
            # The version case format is one tab-separated pair per line.
            if any(c in text for text in (left, right) for c in "\t\n"):
                continue
            row = (binarytype, left, right)
            shards[shard_for(toml_literal(row), settings["shards"])].append(row)
        print(
            f"- `{binarytype}`: {len(pool)} observed versions, {len(pairs)} ordered pairs; "
            f"{rejected} parser error outcomes (compared by the respective recipe job)",
            file=report,
        )

    with (root / "version-pairs.tsv").open("w", encoding="utf-8") as mapping:
        print("case\tindex\tbinarytype\tleft (JSON)\tright (JSON)", file=mapping)
        for shard, pairs in sorted(shards.items()):
            case = root / "cases" / f"versions-{shard:03d}"
            case.mkdir(parents=True)
            # Version comparison has no architecture-dependent inputs.
            (case / "case.toml").write_text('arches = ["noarch"]\n', encoding="ascii")
            with (case / "input.versions").open("w", encoding="utf-8") as versions:
                for index, (binarytype, left, right) in enumerate(pairs):
                    print(binarytype, left, right, sep="\t", file=versions)
                    print(case.name, index, binarytype, json.dumps(left), json.dumps(right),
                          sep="\t", file=mapping)
            yield "version", case


def describe_pins(report, manifest, family):
    print("## Corpus pins\n", file=report)
    if family.startswith("debian-") or family == "versions":
        debian = manifest["debian"]
        suite = debian["suite"]
        print(f"- Debian snapshot (`{suite}`): `{debian['snapshot']}`", file=report)
        for component, digest in sorted(debian["sources_sha256"].items()):
            print(f"  - `dists/{suite}/{component}/source/Sources.xz` SHA-256: `{digest}`", file=report)
    if family in ("arch", "versions"):
        arch = manifest["arch"]
        repositories = ", ".join(f"`{repo}`" for repo in arch["repositories"])
        print(f"- Arch packaging state commit: `{arch['commit']}` ({repositories})", file=report)
    if family in ("alpine", "versions"):
        print(f"- Alpine aports commit: `{manifest['alpine']['commit']}`", file=report)
    if family == "versions":
        settings = manifest["versions"]
        print(f"- Version pair sampling seed: `{settings['seed']}`; "
              f"configured random draws per type: `{settings['random_pairs_per_type']}`", file=report)


def describe_fingerprint(report, path):
    # Keep the header first and sort data rows bytewise so sha256sum of the TSV reproduces this.
    with path.open("r+b") as mapping:
        header = mapping.readline()
        rows = sorted(mapping)
        mapping.seek(len(header))
        digest = sha256(header)
        for row in rows:
            mapping.write(row)
            digest.update(row)
    print(f"\n## Corpus fingerprint\n\n- `{path.name}` SHA-256: `{digest.hexdigest()}`", file=report)
    print(f"- Input rows: {len(rows)}", file=report)


def describe(report, family, rows, limit):
    excluded = [row for row in rows if row.reason is not None]
    qualifier = f"sample, limit {limit}" if limit is not None else "pinned corpus"
    print(f"\n## {family}\n\n{len(rows) - len(excluded)} recipes ({qualifier}), "
          f"{len(excluded)} exclusions.\n", file=report)
    if family == "arch":
        counts = Counter(row.identity.split("/", 1)[0] for row in rows)
        for repo, count in sorted(counts.items()):
            print(f"- `{repo}`: {count} packages", file=report)
    for row in excluded:
        print(f"- `{row.identity}`: {row.reason}", file=report)


def prepare(args):
    with (HERE / "recipes.toml").open("rb") as file:
        manifest = tomllib.load(file)
    with (args.out / "coverage.md").open("w", encoding="utf-8") as report:
        describe_pins(report, manifest, args.family)
        if args.family == "versions":
            cases = make_version_batches(args.out, manifest, args.cache, args.rust_bin, args.limit, report)
            for kind, case in cases:
                print(kind, case, sep="\t")
            describe_fingerprint(report, args.out / "version-pairs.tsv")
            return
        cache = Cache(args.cache / args.family)
        section, rows = collect(args.family, manifest, cache, args.limit)
        describe(report, args.family, rows, args.limit)
        config = debian_config(section["config"], cache) if args.family.startswith("debian-") else None
        sources = args.out / "sources.tsv"
        with sources.open("w", encoding="utf-8", newline="\n") as mapping:
            print("case base\tidentity\tsource\tsha256", file=mapping)
            for row in rows:
                if row.blob:
                    print(name_for(args.family, row.identity), row.identity, row.source, row.blob.name,
                          sep="\t", file=mapping)
        describe_fingerprint(report, sources)
        for case, _ in make_batches(args.out / "cases", args.family, manifest["arches"], section, rows, config):
            print("recipe", case, sep="\t")


def split(case, source, dest, usage):
    ids = json.loads((case / "recipe-ids.json").read_bytes())
    document = json.loads(source.read_bytes())
    if usage is not None:
        with usage.open("w", encoding="ascii") as output:
            for identity, work, limits in zip(
                ids, document["usage"], document["resource_limits"], strict=True,
            ):
                print(json.dumps({"id": identity, "usage": work, "resource_limits": limits}), file=output)
        document = document["result"]
    with (case / "case.toml").open("rb") as manifest:
        expected_arches = set(tomllib.load(manifest)["arches"])
    if document.keys() != expected_arches or any(
        len(arch["recipes"]) != len(ids) for arch in document.values()
    ):
        raise ValueError(f"{source}: recipe outputs do not match batch {case.name}")
    # Stable diff paths do not change when other recipes enter or leave a shard.
    for index, identity in enumerate(ids):
        # Each document then has the shape of a single-recipe case.
        result = {arch: row["recipes"][index] for arch, row in document.items()}
        (dest / f"{identity}.json").write_text(json.dumps(result, separators=(",", ":")), encoding="ascii")


def main():
    global deadline
    parser = ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fetch = commands.add_parser("fetch")
    fetch.add_argument("family", choices=FAMILIES)
    fetch.add_argument("cache", type=Path)
    fetch.add_argument("--max-seconds", type=int)
    setup = commands.add_parser("prepare")
    setup.add_argument("family", choices=(*FAMILIES, "versions"))
    setup.add_argument("cache", type=Path)
    setup.add_argument("out", type=Path)
    setup.add_argument("rust_bin", type=Path)
    setup.add_argument("--limit", type=int, help="sample only this many inputs per source family")
    unpack = commands.add_parser("split")
    unpack.add_argument("case", type=Path)
    unpack.add_argument("source", type=Path)
    unpack.add_argument("dest", type=Path)
    unpack.add_argument("--usage", type=Path, help="extract Rust recipe measurements as NDJSON")
    args = parser.parse_args()
    try:
        if args.command == "fetch":
            if args.max_seconds is not None:
                if args.max_seconds < 1:
                    parser.error("--max-seconds must be positive")
                deadline = monotonic() + args.max_seconds
            with (HERE / "recipes.toml").open("rb") as file:
                manifest = tomllib.load(file)
            cache = Cache(args.cache / args.family)
            section, rows = collect(args.family, manifest, cache, None)
            if args.family.startswith("debian-"):
                debian_config(section["config"], cache)
            print(f"cached {len(rows)}/{len(rows)}", file=sys.stderr)
        elif args.command == "prepare":
            if args.limit is not None and args.limit < 1:
                parser.error("--limit must be positive")
            prepare(args)
        else:
            split(args.case, args.source, args.dest, args.usage)
    except FetchDeadline:
        print("recipe corpus fetch: time limit reached", file=sys.stderr)
        return 75
    except (ValueError, OSError, tarfile.TarError, Excluded, subprocess.SubprocessError) as error:
        print(f"recipe corpus {args.command}: {error}", file=sys.stderr)
        return 1
    finally:
        deadline = None
    return 0
