"""Native Bookworm APT checks; the loopback server alters only test responses."""

import gzip
import hashlib
import http.client
import os
import pwd
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


INPUT = Path("/input")
PACKAGES = {"obsr-app": "amd64", "obsr-lib": "amd64", "obsr-support": "all"}
INDEXES = ("Packages", "Packages.gz", "Sources", "Sources.gz")
METADATA = ("Release", "Release.gpg", "InRelease", *INDEXES)
NAME = r"[a-zA-Z0-9][a-zA-Z0-9.+_~-]*"
BAD_SIGNATURE = r"BADSIG|ERRSIG|NODATA|invalid signature"
BAD_HASH = r"Hash Sum mismatch"
TRANSPORT_ERROR = (
    r"Could not (connect|resolve)|Connection (failed|timed out|refused)|"
    r"Temporary failure resolving|Certificate verification failed|[45][0-9]{2} Bad Gateway"
)


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def apt_rejection(returncode, output, reason):
    diagnostics = "\n".join(line for line in output.splitlines()
                            if line.startswith(("E:", "W:", "Err:", "  ")))
    if returncode == 100 and not re.search(TRANSPORT_ERROR, diagnostics, re.IGNORECASE):
        match = re.search(reason, diagnostics)
        if match is not None:
            return match[0]
    return None


def run(*args, cwd=None, env=None, reject=None, label=None):
    result = subprocess.run(
        args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=90,
    )
    if reject is None:
        require(result.returncode == 0, f"{label or args[0]} failed:\n{result.stdout}")
    else:
        observed = apt_rejection(result.returncode, result.stdout, reject)
        require(
            observed is not None,
            f"{label}: expected APT rejection ({reject}):\n{result.stdout}",
        )
        print(f"Rejected {label}: {observed}", flush=True)
    return result.stdout


def fields(data):
    """Read deb822 paragraphs, keeping continuation lines for checksum tables."""
    record = {}
    key = None
    for line in data.decode().splitlines():
        if not line:
            if record:
                yield record
            record, key = {}, None
        elif line[0].isspace():
            require(key is not None, "continuation without a deb822 field")
            record[key] += "\n" + line.strip()
        else:
            key, separator, value = line.partition(":")
            key = key.lower()
            require(separator and key not in record, f"invalid or duplicate field: {line}")
            record[key] = value.strip()
    if record:
        yield record


def checksums(record, field):
    entries = {}
    for line in record[field].splitlines():
        if not line:
            continue
        sha, size, name = line.split()
        require(re.fullmatch(NAME, name) and name not in entries, f"invalid entry: {line}")
        require(re.fullmatch(r"[0-9a-f]{64}", sha) and size.isdecimal(), f"bad SHA-256 entry: {line}")
        entries[name] = (sha, int(size))
    return entries


def digest(data):
    return hashlib.sha256(data).hexdigest(), len(data)


def check_bytes(path, data, indexed, build=None):
    got = digest(data)
    require(got == indexed, f"{path}: different from signed size/SHA-256: {got} != {indexed}")
    if build is not None:
        require(got[0] == build[Path(path).name], f"{path}: different from build download")


def build_hashes():
    hashes = {}
    for line in (INPUT / "expected.tsv").read_text().splitlines():
        sha, name = line.split("\t")
        require(
            re.fullmatch(NAME, name) and re.fullmatch(r"[0-9a-f]{64}", sha) and name not in hashes,
            f"invalid build digest manifest row: {line}",
        )
        hashes[name] = sha
    return hashes


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def public_repo(url, ca):
    parts = urllib.parse.urlsplit(url)
    require(
        parts.scheme == "https" and parts.hostname and not parts.username and not parts.password
        and not parts.query and not parts.fragment and not re.search(r"[\s\"\\]", url),
        "expected a public HTTPS repository URL without credentials",
    )
    https = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca))),
        NoRedirect(),
    )

    def get(path):
        require(re.fullmatch(rf"(?:amd64/|all/|src/)?{NAME}", path), f"invalid repository path: {path}")
        try:
            with https.open(f"{url}/{urllib.parse.quote(path, safe='/')}", timeout=15) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            with error:
                return error.code, b""

    return get


def fetch(origin, path):
    status, data = origin(path)
    require(status == 200, f"GET {path}: expected HTTP 200, got {status}")
    return data


@contextmanager
def replay(origin):
    """Reverse proxy to one HTTPS origin, with exact-path overrides for a single case."""
    overrides, requests = {}, []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            # Bookworm requests /./InRelease for a flat "Suites: ./" entry.
            path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path).lstrip("/").removeprefix("./")
            try:
                if path in overrides:
                    data = overrides[path]
                    status, data = (404, b"") if data is None else (200, data)
                else:
                    status, data = origin(path)
            except (OSError, http.client.HTTPException, Failure) as error:
                print(f"Proxy upstream {path}: {error}", file=sys.stderr, flush=True)
                status, data = 502, b""
            requests.append((path, status))
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", overrides, requests
        finally:
            server.shutdown()
            thread.join()


def fingerprint_of(key, home):
    info = run("gpg", "--homedir", home, "--batch", "--with-colons", "--show-keys", key)
    rows = [row.split(":") for row in info.splitlines()]
    public = [i for i, row in enumerate(rows) if row[0] == "pub"]
    require(len(public) == 1 and rows[public[0] + 1][0] == "fpr", f"expected one primary key: {key.name}")
    return rows[public[0] + 1][9]


def verify_release(snapshot, keyring, fingerprint, scratch):
    for name in ("Release", "Release.gpg", "InRelease"):
        (scratch / name).write_bytes(snapshot[name])
    clear = scratch / "clear"
    clear.unlink(missing_ok=True)
    for name, extra in (("InRelease", ("--output", clear)), ("Release.gpg", ())):
        files = [scratch / name] if extra else [scratch / name, scratch / "Release"]
        output = run("gpgv", "--status-fd", "1", "--keyring", keyring, *extra, *files)
        valid = [line.split() for line in output.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
        require(
            len(valid) == 1 and fingerprint in (valid[0][2], valid[0][-1]),
            f"{name}: signature does not match the pinned primary key",
        )
    raw = snapshot["Release"]
    require(clear.read_bytes() in (raw, raw + b"\n"), "InRelease embeds different Release content")
    release, = fields(raw)
    require(
        release["archive"] == release["codename"] == "standard"
        and release["label"] == "obsr-e2e:debian"
        and release["origin"].endswith("/obsr-e2e:debian/standard")
        and set(release["architectures"].split()) == {"amd64", "all"},
        "Release metadata does not identify the fixture repository",
    )
    table = checksums(release, "sha256")
    require(table.keys() == set(INDEXES), "unexpected Release indexes")
    for name, indexed in table.items():
        check_bytes(name, snapshot[name], indexed)
    for name in ("Packages", "Sources"):
        require(gzip.decompress(snapshot[name + ".gz"]) == snapshot[name], f"different compressed {name}")


def check_version(name, version, generation):
    upstream = "1.0" if name == "obsr-app" or generation == 1 else "2.0"
    require(re.fullmatch(re.escape(upstream) + r"(?:-[0-9]+(?:\.[0-9]+)*)?", version),
            f"{name}: unexpected version {version} for generation {generation}")


def binary_index(data, generation):
    result = {}
    for record in fields(data):
        name, arch, version = (record[key] for key in ("package", "architecture", "version"))
        require(name in PACKAGES and name not in result and arch == PACKAGES[name],
                f"unexpected Packages entry: {name}/{arch}")
        check_version(name, version, generation)
        path = record["filename"].removeprefix("./")
        require(path == f"{arch}/{name}_{version}_{arch}.deb", f"invalid binary path {path}")
        result[name] = (version, path, (record["sha256"], int(record["size"])))
    require(result.keys() == PACKAGES.keys(), "Packages is missing fixture binaries")
    return result


def source_index(data, generation):
    result = {}
    for record in fields(data):
        name, version = record["package"], record["version"]
        require(name in PACKAGES and name not in result and record["directory"] == "src",
                f"unexpected Sources entry: {name}")
        check_version(name, version, generation)
        members = checksums(record, "checksums-sha256")
        dsc = f"{name}_{version}.dsc"
        require(len(members) > 1 and dsc in members, f"incomplete source group for {name}")
        result[name] = (version, dsc, members)
    require(result.keys() == PACKAGES.keys(), "Sources is missing fixture packages")
    return result


def phase_sources(data, generation, phase):
    if phase != "restricted":
        return source_index(data, generation)
    require(not data, "restricted repository still publishes source entries")
    return {}


def debug_paths(build):
    names = [
        name for name in build
        if name.endswith(".ddeb") or re.fullmatch(r".+-dbgsym_.+\.deb", name)
    ]
    require(names, "fixture build made no debug package")
    result = []
    for name in names:
        arch = name.rsplit("_", 1)[-1].split(".", 1)[0]
        require(arch in ("amd64", "all"), f"invalid debug artifact: {name}")
        result.append(f"{arch}/{name}")
    return result


def verify_artifacts(origin, snapshot, binaries, sources, debug, build):
    binary_names = {Path(path).name for _, path, _ in binaries.values()}
    require(
        binary_names == {name for name in build if name.endswith(".deb")}
        - {Path(path).name for path in debug},
        "Packages does not cover exactly the ordinary build outputs",
    )
    for _, path, indexed in binaries.values():
        snapshot[path] = fetch(origin, path)
        check_bytes(path, snapshot[path], indexed, build)
    for name, (version, dsc, members) in sources.items():
        for member, indexed in members.items():
            path = "src/" + member
            require(not member.endswith((".deb", ".ddeb", ".changes")), f"non-source member {path}")
            snapshot[path] = fetch(origin, path)
            check_bytes(path, snapshot[path], indexed, build)
        raw = snapshot["src/" + dsc]
        if raw.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----"):
            raw = raw.split(b"\n\n", 1)[1].split(b"\n-----BEGIN PGP SIGNATURE-----", 1)[0]
            raw = re.sub(rb"(?m)^- ", b"", raw)
        record, = fields(raw)
        require(record["source"] == name and record["version"] == version, f"wrong source header: {dsc}")
        require(checksums(record, "checksums-sha256") == {k: v for k, v in members.items() if k != dsc},
                f"{dsc}: signed Sources group differs from descriptor references")


class Apt:
    def __init__(self, scratch, name, uri, key, fingerprint, ca, compression="gz"):
        self.name = name
        self.root = scratch / name
        self.root.mkdir(mode=0o755)
        self.cwd = self.root / "download"
        self.cwd.mkdir(mode=0o755)
        sandbox = pwd.getpwnam("_apt")
        os.chown(self.cwd, sandbox.pw_uid, sandbox.pw_gid)
        self.lists = self.root / "lists"
        self.archives = self.root / "archives"
        self.lists.mkdir()
        self.archives.mkdir()
        source = self.root / "obsr.sources"
        source.write_text(f"Types: deb deb-src\nURIs: {uri}\nSuites: ./\nSigned-By: {key} {fingerprint}\n")
        conf = self.root / "apt.conf"
        conf.write_text(f"""Dir::Etc::Parts "/dev/null";
Dir::Etc::Main "/dev/null";
Dir::Etc::SourceList "{source}";
Dir::Etc::SourceParts "/dev/null";
Dir::State::Lists "{self.lists}";
Dir::Cache::Archives "{self.archives}";
Dir::Cache::PkgCache "";
Dir::Cache::SrcPkgCache "";
APT::Architecture "amd64";
APT::Architectures {{ "amd64"; }};
APT::Update::Error-Mode "any";
APT::Keep-Downloaded-Packages "true";
Acquire::Languages "none";
Acquire::Retries "0";
Acquire::PDiffs "false";
Acquire::By-Hash "false";
Acquire::http::Proxy "DIRECT";
Acquire::https::Proxy "DIRECT";
Acquire::http::Timeout "15";
Acquire::https::Timeout "15";
Acquire::http::AllowRedirect "false";
Acquire::https::AllowRedirect "false";
Acquire::https::CAInfo "{ca}";
Acquire::CompressionTypes::Order {{ "{compression}"; }};
""")
        self.env = {**os.environ, "APT_CONFIG": str(conf)}

    def run(self, *args, reject=None):
        return run("apt-get", *args, cwd=self.cwd, env=self.env,
                   reject=reject, label=f"{self.name} {' '.join(args)}")

    def check_update(self, snapshot, mode):
        self.run("update")
        selected = ("InRelease",) if mode == "direct" else ("Release", "Release.gpg")
        for name in ("InRelease", "Release", "Release.gpg"):
            cached = list(self.lists.glob(f"*_{name}"))
            if name in selected:
                require(len(cached) == 1 and cached[0].read_bytes() == snapshot[name],
                        f"{self.name}: native APT did not use the verified {name}")
            else:
                require(not cached, f"{self.name}: unexpected cached {name}")


def uninstalled():
    listing = run("dpkg-query", "-W", "-f=${Package}\n")
    require(not (set(listing.splitlines()) & PACKAGES.keys()) and not Path("/usr/bin/obsr-app").exists(),
            "fixture was installed before a successful live install")


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def corrupt_signature(data):
    packet = re.search(
        rb"-----BEGIN PGP SIGNATURE-----\r?\n(?:[^\r\n]+\r?\n)*\r?\n"
        rb"(?:[A-Za-z0-9+/=]+\r?\n){2}([A-Za-z0-9+/])", data,
    )
    require(packet is not None, "could not locate armored OpenPGP packet")
    offset = packet.start(1)
    return data[:offset] + (b"B" if data[offset:offset + 1] == b"A" else b"A") + data[offset + 1:]


def alternate_signature(snapshot, home, scratch, mode):
    name = "InRelease" if mode == "direct" else "Release.gpg"
    gpg = ("gpg", "--batch", "--homedir", home)
    run(*gpg, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key",
        "OBSR APT test alternate signer", "ed25519", "sign", "0")
    alt = scratch / "alternate.gpg"
    key = scratch / "alternate.asc"
    release = scratch / "alternate.Release"
    signed = scratch / f"alternate.{name}"
    release.write_bytes(snapshot["Release"])
    run(*gpg, "--output", alt, "--export")
    run(*gpg, "--armor", "--output", key, "--export")
    run(*gpg, "--armor", "--output", signed,
        "--clearsign" if mode == "direct" else "--detach-sign", release)
    signed_files = (signed,) if mode == "direct" else (signed, release)
    output = run("gpgv", "--status-fd", "1", "--keyring", alt, *signed_files)
    require(f"[GNUPG:] VALIDSIG {fingerprint_of(key, home)} " in output,
            "alternate signature not valid under the alternate key")
    run("gpgconf", "--homedir", home, "--kill", "gpg-agent")
    return {name: signed.read_bytes(), "Release.key": key.read_bytes()}


def negative_cases(snapshot, binaries, sources, make_client, mode, home, scratch):
    # After a verified fetch, replay frozen bytes for all unaffected paths.
    with replay(lambda path: (200, snapshot[path]) if path in snapshot else (404, b"")) as proxy:
        uri, overrides, requests = proxy
        baseline = {} if mode == "direct" else {"InRelease": None}

        def mutation(label, altered, command, reason, required_path, compression="gz"):
            overrides.clear()
            overrides.update(baseline | altered)
            requests.clear()
            apt = make_client(label, uri, compression)
            uninstalled()
            if command != ("update",):
                apt.check_update(snapshot, mode)
            start = len(requests)
            apt.run(*command, reject=reason)
            require((required_path, 200) in requests[start:], f"{label}: bad {required_path} was never served")
            if mode == "direct":
                require(not any(path in ("Release", "Release.gpg") for path, _ in requests),
                        f"{label}: rejected InRelease must not fall back to detached metadata")
            uninstalled()
            return apt.cwd

        signature = "InRelease" if mode == "direct" else "Release.gpg"
        plaintext = "InRelease" if mode == "direct" else "Release"
        mutation("bad-signature", {signature: corrupt_signature(snapshot[signature])},
                 ("update",), BAD_SIGNATURE, signature)
        changed = snapshot[plaintext].replace(b"Archive: standard\n", b"Archive: tampered\n", 1)
        require(changed != snapshot[plaintext], f"could not tamper {plaintext} plaintext")
        mutation("bad-release", {plaintext: changed}, ("update",), r"BADSIG", plaintext)
        mutation("wrong-signer", alternate_signature(snapshot, home, scratch, mode),
                 ("update",), r"NO_PUBKEY", signature)

        if mode == "direct":
            for path in INDEXES:
                compressed = path.endswith(".gz")
                # Change only a gzip mtime byte; the stream still decompresses.
                altered = {path: flip(snapshot[path], 4 if compressed else 0)}
                if not compressed:
                    altered[path + ".gz"] = None
                mutation(f"bad-{path}", altered, ("update",), BAD_HASH, path,
                         "gz" if compressed else "uncompressed")
            for name, (version, path, _) in binaries.items():
                mutation(f"bad-{name}.deb", {path: flip(snapshot[path], 0)},
                         ("-y", "install", f"{name}={version}"), BAD_HASH, path)
            for name, (version, _, members) in sources.items():
                for member in members:
                    path = f"src/{member}"
                    cwd = mutation(f"bad-{member}", {path: flip(snapshot[path], 0)},
                                   ("source", "--only-source", f"{name}={version}"), BAD_HASH, path)
                    require(not (cwd / member).exists() and not any(p.is_dir() for p in cwd.iterdir()),
                            f"unauthenticated source member accepted: {path}")


def verify_installed(apt, binaries, generation):
    apt.run("-y", "--no-install-recommends", "install",
            *(f"{name}={version}" for name, (version, _, _) in binaries.items()))
    for name, (version, path, indexed) in binaries.items():
        result = run("dpkg-query", "-W", "-f=${db:Status-Status}\t${Version}\t${Architecture}", name)
        require(result == f"installed\t{version}\t{PACKAGES[name]}", f"unexpected installed {name}: {result}")
        check_bytes(path, (apt.archives / Path(path).name).read_bytes(), indexed)
    output = run("/usr/bin/obsr-app")
    require(output == f"compiled={generation} runtime={generation}\n", f"unexpected obsr-app output: {output!r}")
    print("Installed:", " ".join(f"{name}={value[0]}" for name, value in binaries.items()), output.strip(), flush=True)


def verify_sources(apt, sources, generation):
    for name, (version, _, members) in sources.items():
        apt.run("source", "--only-source", f"{name}={version}")
        for member, indexed in members.items():
            check_bytes(member, (apt.cwd / member).read_bytes(), indexed)
        upstream = version.split("-", 1)[0]
        expanded = apt.cwd / f"{name}-{upstream}"
        require((expanded / "debian/control").is_file(), f"{name}: missing unpacked Debian source")
        if name == "obsr-app":
            require("obsr_runtime()" in (expanded / "main.c").read_text(), "unexpected unpacked application")
        elif name == "obsr-lib":
            require(f"#define OBSR_COMPILED {generation}" in (expanded / "obsr.h").read_text().splitlines(),
                    "unexpected unpacked library generation")
        else:
            require((expanded / "message.txt").read_text() == f"support={generation}\n",
                    "unexpected unpacked support generation")
    print("Fetched and expanded sources:", " ".join(sources), flush=True)


def check_old_urls(origin, old, debug):
    paths = {f"src/{member}" for _, _, members in old.values() for member in members} | set(debug)
    for path in sorted(paths):
        status, _ = origin(path)
        require(status in (403, 404), f"restricted old URL {path}: expected HTTP 403/404, got {status}")
    return len(paths)


@contextmanager
def detached_client(origin, snapshot, make_client, phase, scratch, ring, fingerprint):
    with replay(origin) as (uri, overrides, requests):
        overrides["InRelease"] = None
        apt = make_client("live", uri, "uncompressed")
        if phase == "v2":
            old = {name: (INPUT / "v1" / name).read_bytes() for name in METADATA}
            verify_release(old, ring, fingerprint, scratch)
            stale = binary_index(old["Packages"], 1)
            overrides.update({name: data for name, data in old.items() if name != "InRelease"})
            apt.check_update(old, "detached")
            output = apt.run("-y", "install", *(f"{name}={v[0]}" for name, v in stale.items()),
                             reject=rf"{BAD_HASH}|404\s+Not Found")
            require(
                any(Path(path).name in output and (path, 404) in requests
                    for _, path, _ in stale.values())
                or (re.search(BAD_HASH, output) and any(
                    Path(path).name in output and (path, 200) in requests for _, path, _ in stale.values()
                )),
                "stale failure did not identify an indexed package response",
            )
            uninstalled()
            # Keep the stale lists, but never reuse any archive fetched in the failed transaction.
            for deb in apt.archives.rglob("*.deb"):
                deb.unlink()
            overrides.clear()
            overrides["InRelease"] = None
            requests.clear()
        apt.check_update(snapshot, "detached")
        fallback = (("InRelease", 404), ("Release", 200), ("Release.gpg", 200))
        require(
            all(request in requests for request in fallback)
            and sorted(fallback, key=requests.index) == list(fallback),
            "native APT did not request the fallback pair after InRelease 404",
        )
        print("APT fallback: InRelease HTTP 404, Release + Release.gpg verified", flush=True)
        yield apt


def main(url, phase, mode, scratch):
    scratch.chmod(0o755)
    fingerprint = (INPUT / "fingerprint").read_text().strip().upper()
    require(re.fullmatch(r"(?:[A-F0-9]{40}|[A-F0-9]{64})", fingerprint), "expected a complete project fingerprint")
    home = scratch / "gnupg"
    home.mkdir(mode=0o700)
    key, ring, ca = (scratch / name for name in ("project.asc", "project.gpg", "ca.pem"))
    key.write_bytes((INPUT / key.name).read_bytes())
    ca.write_bytes((INPUT / ca.name).read_bytes())
    key.chmod(0o644)
    ca.chmod(0o644)
    origin = public_repo(url, ca)
    snapshot = {name: fetch(origin, name) for name in (*METADATA, "Release.key")}
    published_key = scratch / "Release.key"
    published_key.write_bytes(snapshot[published_key.name])
    for candidate in (key, published_key):
        require(fingerprint_of(candidate, home) == fingerprint, f"wrong primary key in {candidate.name}")
    run("gpg", "--homedir", home, "--batch", "--output", ring, "--dearmor", key)
    verify_release(snapshot, ring, fingerprint, scratch)
    print(f"{phase}/{mode}: {run('apt-get', '--version').splitlines()[0]}; signer {fingerprint}", flush=True)

    generation = 1 if phase == "v1" else 2
    build = build_hashes()
    binaries = binary_index(snapshot["Packages"], generation)
    debug = debug_paths(build)
    sources = phase_sources(snapshot["Sources"], generation, phase)
    if phase == "restricted":
        old = source_index((INPUT / "v2/Sources").read_bytes(), 2)
        count = check_old_urls(origin, old, debug)
        print(f"Restricted: {count} old source/debug URLs return HTTP 403/404", flush=True)
    else:
        for path in debug:
            require(digest(fetch(origin, path))[0] == build[Path(path).name], f"{path}: debug build digest mismatch")
    verify_artifacts(origin, snapshot, binaries, sources, debug, build)
    print(f"Verified Release -> both index encodings -> {len(binaries)} binaries and {len(sources)} source groups", flush=True)

    def make_client(name, uri, compression="gz"):
        return Apt(scratch, name, uri, key, fingerprint, ca, compression)

    uninstalled()
    if phase == "v1":
        negative_cases(snapshot, binaries, sources, make_client, mode, home, scratch)

    def positive(apt):
        if phase == "restricted":
            for name in PACKAGES:
                apt.run("source", "--only-source", name,
                        reject="Unable to find a source package|You must put some 'deb-src' URIs")
                require(not any(apt.cwd.iterdir()), "restricted source command wrote files")
        else:
            verify_sources(apt, sources, generation)
        uninstalled()
        verify_installed(apt, binaries, generation)

    if mode == "detached":
        with detached_client(origin, snapshot, make_client, phase, scratch, ring, fingerprint) as apt:
            positive(apt)
    else:
        apt = make_client("live", url)
        apt.check_update(snapshot, "direct")
        print("APT direct: verified native InRelease", flush=True)
        positive(apt)


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory(prefix="obsr-apt-") as work:
            main(sys.argv[1].rstrip("/"), *sys.argv[2:], Path(work))
    except (Failure, KeyError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit(f"APT verification failed: {error}")
