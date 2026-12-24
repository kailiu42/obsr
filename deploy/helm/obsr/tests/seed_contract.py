import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit
from xml.etree import ElementTree as ET

import yaml


SEED = Path(__file__).resolve().parents[3] / "staging" / "seed"
PROJECT_CONFIG = (SEED / "prjconf").read_bytes()
BASE_NAME = "openSUSE:Leap:16.0:Base"
LEAP_NAME = "openSUSE:Leap:16.0"
HOME_NAME = "home:admin"
BASE = f"/source/{BASE_NAME}"
LEAP = f"/source/{LEAP_NAME}"
HOME = f"/source/{HOME_NAME}"
PROJECTS = {
    BASE: (BASE_NAME, "disable", None),
    LEAP: (LEAP_NAME, "enable", BASE_NAME),
    HOME: (HOME_NAME, None, LEAP_NAME),
}
SIGNED_PROJECTS = (LEAP, HOME)
REPO = f"/build/{BASE_NAME}/standard/x86_64/_repository"
PACKAGES = ("glibc", "kernel", "zlib", "gawk", "hello")
PACKAGE_ROUTES = {f"{LEAP}/{pkg}": pkg for pkg in PACKAGES}
INITIAL_WRITES = [
    ("PUT", BASE + "/_meta"),
    ("PUT", BASE + "/_config"),
    ("PUT", REPO + "/base.cpio"),
    ("PUT", LEAP + "/_meta"),
    ("POST", LEAP),
    ("PUT", HOME + "/_meta"),
    ("POST", HOME),
]
TOKEN_ENDPOINT = "/protocol/openid-connect/token"
STAGING_ISSUER = "http://keycloak-obsr-staging.obsr-staging.svc:8080/realms/obsr-staging"
CLIENT_SECRET = "fixture-client-secret+a&b=c"
TOKEN_PREFIX = "fixture.oidc.access-token"
CREDENTIALS = (CLIENT_SECRET, quote(CLIENT_SECRET, safe=""), TOKEN_PREFIX)
PROXY_ENV = ("http_proxy", "https_proxy", "no_proxy", "all_proxy")
PROXIED_UPSTREAM = "http://seed-upstream.invalid"
OBS_ORIGIN = "https://api.opensuse.org"
SLFO_REPOSITORY = "public/build/SUSE:SLFO:1.2/standard/x86_64/_repository"
RPM_PATHS = {
    "gcc": "x86_64/gcc-1.2-3.x86_64.rpm",
    "libgcc": "x86_64/libgcc-1.2~rc1-3.x86_64.rpm",
    "libgcc-compat": f"{SLFO_REPOSITORY}/libgcc-compat.rpm",
}
RPM_FILENAMES = {name: path.rsplit("/", 1)[1] for name, path in RPM_PATHS.items()}
RPM_ROUTES = {
    name: ("/obs/" if path.startswith("public/") else "/cdn/") + path
    for name, path in RPM_PATHS.items()
}
IMAGE = None


def cpio(files):
    archive = bytearray()
    for index, (name, body) in enumerate([*files.items(), ("TRAILER!!!", b"")], 1):
        name = name.encode() + b"\0"
        fields = (index, stat.S_IFREG | 0o644, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name), 0)
        archive.extend(b"070701" + "".join(f"{n:08x}" for n in fields).encode())
        archive.extend(name)
        archive.extend(b"\0" * (-len(archive) % 4))
        archive.extend(body)
        archive.extend(b"\0" * (-len(archive) % 4))
    return bytes(archive)


def read_cpio(archive):
    files = {}
    offset = 0
    while True:
        assert archive[offset:offset + 6] == b"070701", "invalid newc archive"
        size = int(archive[offset + 54:offset + 62], 16)
        name_len = int(archive[offset + 94:offset + 102], 16)
        start = offset + 110
        name = archive[start:start + name_len - 1].decode()
        assert archive[start + name_len - 1] == 0
        if name == "TRAILER!!!":
            return files
        assert name not in files
        start = (start + name_len + 3) & ~3
        files[name] = archive[start:start + size]
        offset = (start + size + 3) & ~3


def rpm(files):
    # An RPM lead, padded signature header and unpadded main header. Two
    # nontrivial index/data lengths ensure the reader uses both header sizes.
    def header(data):
        index = struct.pack(">IIII", 1000, 6, 0, 1)
        return b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", 1, len(data)) + index + data

    lead = b"\xed\xab\xee\xdb\x03\x00" + bytes(90)
    signature = header(b"signed\0")
    return lead + signature + bytes(-len(signature) % 8) + header(b"fixture\0") + gzip.compress(cpio(files), mtime=0)


class State:
    def __init__(self):
        self.objects = {}
        self.config = None  # b"" is a deliberate, versioned deletion.
        self.repo = {}
        self.keys = {}
        self.missing_key_probes = set()
        self.committed = {}
        self.staged = {}
        self.writes = []
        self.downloads = []
        self.tokens = 0
        self.last_download_token = 0
        self.upstream = {}
        self.expected_sources = {}
        self.fail = {}
        self.errors = []
        self.missing_blobs = False
        self.invalid_token = False

    def fixtures(self, root):
        def lock_row(name, path, data, spec="", *, route=None):
            self.upstream[route or "/cdn/" + path] = data
            return " ".join(filter(None, (name, path, hashlib.sha256(data).hexdigest(), spec)))

        base_rows = [
            lock_row(name, path, rpm({"binary": name.encode()}), route=RPM_ROUTES[name])
            for name, path in RPM_PATHS.items()
        ]
        source_rows = []
        for pkg in PACKAGES:
            spec = f"{pkg}.spec" if pkg != "kernel" else "kernel-default.spec"
            recipe = f"Name: {pkg}\nVersion: 1\n".encode()
            files = {spec: recipe, "patch & fix+.patch": b"patch\n"}
            self.expected_sources[pkg] = files
            if pkg == "kernel":
                source_rows.append(lock_row(
                    pkg, "src/kernel-source.src.rpm",
                    rpm({"kernel-source.spec": b"wrong recipe\n", "patch & fix+.patch": b"patch\n"}), "-"
                ))
                data = rpm({spec: recipe})
                filename = "kernel-default.nosrc.rpm"
            else:
                data = rpm(files)
                filename = f"{pkg}.src.rpm"
            source_rows.append(lock_row(pkg, f"src/{filename}", data, spec))

        for name, rows in (("base.lock", base_rows), ("sources.lock", source_rows)):
            (root / name).write_text("# pinned fixtures\n\n" + "\n".join(rows) + "\n")
        for name in ("seed.sh", "base.xml", "leap.xml", "home.xml"):
            shutil.copyfile(SEED / name, root / name)
        (root / "prjconf").write_bytes(PROJECT_CONFIG)
        (root / "client-secret").write_text(CLIENT_SECRET + "\n")
        (root / "client-secret").chmod(0o600)
        # Following redirects or enabling curl diagnostics via a user's
        # curlrc would defeat the script's transfer and credential contract.
        (root / ".curlrc").write_text("location\nverbose\n")

    def reply(self, method, path, headers, body):
        url = urlsplit(path)
        route = unquote(url.path)
        query = parse_qs(url.query)
        auth = headers.get("Authorization")
        artifact = route.startswith(("/cdn/", "/obs/"))
        if route == TOKEN_ENDPOINT or artifact:
            assert auth is None, "bearer token outside API"
        else:
            assert self.tokens and auth == f"Bearer {TOKEN_PREFIX}.{self.tokens}", "stale or missing bearer"

        if route == TOKEN_ENDPOINT:
            assert method == "POST"
            assert parse_qs(body.decode()) == {
                "grant_type": ["client_credentials"],
                "client_id": ["obsr-staging-seed"],
                "client_secret": [CLIENT_SECRET],
            }
        if artifact:
            assert method == "GET" and not body, "non-GET or request body sent to artifact origin"
            self.downloads.append(route)
            self.last_download_token = self.tokens
        if code := self.fail.pop((method, route), None):
            # Error response bodies must not be echoed, even if they contain credentials.
            return code, f"{CLIENT_SECRET} {TOKEN_PREFIX}".encode()

        if route == TOKEN_ENDPOINT:
            self.tokens += 1
            token = "invalid\nheader" if self.invalid_token else f"{TOKEN_PREFIX}.{self.tokens}"
            return 200, json.dumps({"token_type": "Bearer", "access_token": token, "expires_in": 300}).encode()
        if artifact:
            return 200, self.upstream[route]
        if method == "GET":
            return self.read(route, query)
        self.writes.append((method, route))
        return self.write(method, route, query, body)

    def read(self, route, query):
        if route.endswith("/_meta"):
            target = route.removesuffix("/_meta")
            assert target in PROJECTS or target in PACKAGE_ROUTES
            return (200, self.objects[route]) if route in self.objects else (404, b"")
        if route.endswith("/_history"):
            assert query == {"limit": ["1"]}, query
            target = route.removesuffix("/_history")
            if target == BASE + "/_project":
                assert BASE + "/_meta" in self.objects
                configured = self.config is not None
            else:
                assert target + "/_meta" in self.objects
                configured = PACKAGE_ROUTES[target] in self.committed
            rev = '<revision rev="1"><comment>present</comment></revision>' if configured else ""
            return 200, f"<revisionlist>\n{rev}\n</revisionlist>".encode()
        if route == REPO:
            root = ET.Element("binarylist")
            for name in self.repo:
                ET.SubElement(root, "binary", {"filename": name, "size": "1", "mtime": "42"})
            return 200, ET.tostring(root)
        if route.endswith("/_pubkey"):
            project = route.removesuffix("/_pubkey")
            assert project in SIGNED_PROJECTS and project + "/_meta" in self.objects
            assert not query
            if project in self.keys:
                return 200, self.keys[project]
            self.missing_key_probes.add(project)
            return 404, b""
        raise AssertionError(f"unexpected GET {route}")

    @staticmethod
    def check_project(project, tree):
        name, flag, parent = PROJECTS[project]
        assert tree.tag == "project" and tree.attrib == {"name": name}
        tags = ["title", "description", "person", "repository"]
        if flag:
            tags += ["build", "publish"]
        assert sorted(child.tag for child in tree) == sorted(tags)
        person = tree.find("person")
        assert person.attrib == {"userid": "admin", "role": "maintainer"} and not len(person)
        if flag:
            for tag in ("build", "publish"):
                setting = tree.find(tag)
                assert not setting.attrib and [child.tag for child in setting] == [flag]
                assert not setting[0].attrib and not len(setting[0])
        repo = tree.find("repository")
        assert repo.attrib == {"name": "standard"}
        assert [child.tag for child in repo] == (["path", "arch"] if parent else ["arch"])
        arch = repo.find("arch")
        assert arch.text == "x86_64" and not arch.attrib and not len(arch)
        if parent:
            path = repo.find("path")
            assert path.attrib == {"project": parent, "repository": "standard"} and not len(path)

    def require_signing_keys(self):
        assert all(project in self.keys for project in SIGNED_PROJECTS), "source write before signing keys"

    def write(self, method, route, query, body):
        if method == "PUT" and route.endswith("/_meta"):
            assert not query and route not in self.objects, f"invalid metadata write to {route}"
            target = route.removesuffix("/_meta")
            tree = ET.fromstring(body)
            if target in PROJECTS:
                self.check_project(target, tree)
            else:
                self.require_signing_keys()
                assert tree.tag == "package" and tree.attrib == {
                    "name": PACKAGE_ROUTES[target], "project": LEAP_NAME
                }
            self.objects[route] = body
            return 201, b'<status code="ok"/>'
        if method == "PUT" and route == BASE + "/_config":
            assert not query and BASE + "/_meta" in self.objects and self.config is None
            assert body == PROJECT_CONFIG
            self.config = body
            return 204, b""
        if method == "PUT" and route == REPO + "/base.cpio":
            assert not query, "batch must not wipe existing RPMs"
            assert BASE + "/_meta" in self.objects and self.config is not None
            assert self.tokens > self.last_download_token, "stale token after RPM downloads"
            files = read_cpio(body)
            expected = {RPM_FILENAMES[name]: self.upstream[path] for name, path in RPM_ROUTES.items()}
            for filename, contents in files.items():
                assert filename not in self.repo, "overwriting repository RPM"
                assert contents == expected[filename]
            self.repo.update(files)
            return 200, b'<status code="ok"/>'
        if method == "POST" and route in SIGNED_PROJECTS:
            assert query == {"cmd": ["createkey"]} and route not in self.keys
            assert route + "/_meta" in self.objects and route in self.missing_key_probes
            self.missing_key_probes.remove(route)
            self.keys[route] = f"public key for {route}".encode()
            return 200, b'<status code="ok"/>'
        if route.startswith(LEAP + "/"):
            package, _, name = route.removeprefix(LEAP + "/").partition("/")
            target = f"{LEAP}/{package}"
            self.require_signing_keys()
            assert target in PACKAGE_ROUTES and target + "/_meta" in self.objects
            assert package not in self.committed, "overwriting source revision"
            if method == "PUT":
                assert query == {"rev": ["repository"]} and name, "PUT must stage without committing"
                assert self.tokens > self.last_download_token, "stale token after SRPM downloads"
                self.staged.setdefault(package, {})[name] = body
                return 200, b'<revision rev="repository"/>'
            if method == "POST":
                assert query == {"cmd": ["commitfilelist"]} and not name
                directory = ET.fromstring(body)
                assert directory.tag == "directory"
                files = {}
                for entry in directory:
                    assert entry.tag == "entry"
                    filename = entry.attrib["name"]
                    data = self.staged.get(package, {}).get(filename)
                    if data is None or self.missing_blobs:
                        return 200, b'<directory error="missing"><entry name="missing"/></directory>'
                    assert filename not in files and entry.attrib["md5"] == hashlib.md5(data).hexdigest()
                    files[filename] = data
                assert files == self.expected_sources[package], f"incorrect files for {package}"
                self.committed[package] = files
                return 200, b'<directory rev="1" srcmd5="d41d8cd98f00b204e9800998ecf8427e"/>'
        raise AssertionError(f"unexpected write {method} {route}")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body):
        prefixes = self.server.allowed_prefixes
        assert not prefixes or self.path.startswith(prefixes), "request reached the wrong direct endpoint"
        return self.server.state.reply(self.command, self.path, self.headers, body)

    def describe_request(self):
        return f"{self.command} {self.path}"

    def do_GET(self):
        state = self.server.state
        try:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            status, data = self.reply(body)
        except (AssertionError, KeyError, ValueError, ET.ParseError) as error:
            state.errors.append(f"{self.describe_request()}: {error}")
            status, data = 500, b"fixture assertion failed"
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/redirect-must-not-be-followed")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_PUT = do_POST = do_GET


class ProxyHandler(Handler):
    def describe_request(self):
        return "proxy request"  # A rejected request target may contain credentials.

    def reply(self, body):
        assert self.command == "GET" and not body, "non-download request reached proxy"
        assert "Authorization" not in self.headers, "authorization reached proxy"
        assert "Proxy-Authorization" not in self.headers, "proxy authorization reached proxy"
        assert not any(value in header for name, content in self.headers.items()
                       for header in (name, content) for value in CREDENTIALS), "seed credentials reached proxy"
        assert self.path.startswith(PROXIED_UPSTREAM), "unexpected proxy origin"
        state = self.server.state
        path = self.path.removeprefix(PROXIED_UPSTREAM)
        assert path in state.upstream, "unexpected proxy target"
        self.server.requests.append(self.path)
        return state.reply(self.command, path, self.headers, body)

    do_CONNECT = Handler.do_GET


class SeedLockContract(unittest.TestCase):
    @staticmethod
    def rows(lock):
        for line in (SEED / lock).read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                yield line.split()

    def test_binary_lock_pins_both_origins_and_one_rpm_per_package(self):
        cdn, obs = set(), set()
        for name, path, sha in self.rows("base.lock"):
            self.assertNotIn(name, cdn | obs)
            self.assertRegex(sha, r"^[a-f0-9]{64}$")
            if path.startswith("public/"):
                self.assertEqual(path, f"{SLFO_REPOSITORY}/{name}.rpm")
                obs.add(name)
            else:
                self.assertTrue(path.startswith("distribution/leap/16.0/repo/oss/"), path)
                self.assertTrue(path.endswith(".rpm"), path)
                cdn.add(name)
        self.assertTrue(cdn, "missing Leap CDN packages")
        self.assertTrue(obs, "missing SLFO OBS toolchain")

    def test_source_lock_uses_only_leap_cdn(self):
        packages = set()
        for name, path, sha, _ in self.rows("sources.lock"):
            self.assertTrue(path.startswith("source/distribution/leap/16.0/repo/oss/"), path)
            self.assertTrue(path.endswith((".src.rpm", ".nosrc.rpm")), path)
            self.assertRegex(sha, r"^[a-f0-9]{64}$")
            packages.add(name)
        self.assertEqual(packages, set(PACKAGES))


class SeedContract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="obsr-seed-contract-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.state = State()
        self.state.fixtures(self.root)
        self.server = self.serve()

    def serve(self, handler=Handler, *, allowed_prefixes=()):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.state = self.state
        server.allowed_prefixes = allowed_prefixes
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def seed(self, expected=None, *, issuer="fixture", expected_token_url=None,
             proxy=None, default_obs=False):
        url = f"http://127.0.0.1:{self.server.server_port}"
        root = Path("/fixture") if IMAGE else self.root
        env = {
            "HOME": str(root),
            "CURL_HOME": str(root),
            "TMPDIR": str(root),
            "NO_PROXY": "127.0.0.1",
            "OBSR_SEED_API": url,
            "OBSR_SEED_UPSTREAM": f"{url}/cdn",
            "OBSR_SEED_SECRET_FILE": str(root / "client-secret"),
            "OBSR_SEED_DATA_DIR": str(root),
        }
        if proxy is None:
            env["no_proxy"] = env["NO_PROXY"]
        else:
            # Clean deploy sources this before starting seed; curl ignores uppercase HTTP_PROXY.
            config_map, _ = yaml.safe_load_all((SEED.parent / "deployer-cronjob.yaml").read_text())
            (self.root / "common.sh").write_text(config_map["data"]["common.sh"], encoding="utf-8")
            env.update(HTTP_PROXY=proxy, OBSR_SEED_UPSTREAM=PROXIED_UPSTREAM + "/cdn",
                       BASH_ENV=str(root / "common.sh"))
        if issuer is not None:
            env["OBSR_SEED_ISSUER"] = url if issuer == "fixture" else issuer
        if not default_obs:
            obs_upstream = url if proxy is None else PROXIED_UPSTREAM
            env["OBSR_SEED_OBS_UPSTREAM"] = f"{obs_upstream}/obs"
        if expected_token_url is not None or default_obs:
            # Check the complete default URLs before forwarding to loopback.
            (self.root / "curl-fixture.sh").write_text("""\
curl() {
    local target=${!#}
    case "$target" in
        "$EXPECTED_TOKEN_URL")
            command curl "${@:1:$#-1}" "$FIXTURE_TOKEN_URL" ;;
        "$EXPECTED_OBS_URL")
            command curl "${@:1:$#-1}" "$FIXTURE_OBS_URL" ;;
        "$OBSR_SEED_API"/source/* | "$OBSR_SEED_API"/build/* | "$OBSR_SEED_UPSTREAM"/* | "${OBSR_SEED_OBS_UPSTREAM:-}"/*)
            command curl "$@" ;;
        *)
            printf 'unexpected seed request URL: %s\\n' "$target" >&2
            return 1 ;;
    esac
}
""", encoding="utf-8")
            env.update({
                "BASH_ENV": str(root / "curl-fixture.sh"),
                "EXPECTED_TOKEN_URL": expected_token_url or url + TOKEN_ENDPOINT,
                "FIXTURE_TOKEN_URL": url + TOKEN_ENDPOINT,
                "EXPECTED_OBS_URL": f"{OBS_ORIGIN}/{RPM_PATHS['libgcc-compat']}" if default_obs else "",
                "FIXTURE_OBS_URL": url + RPM_ROUTES["libgcc-compat"],
            })
        args = ["-x", str(root / "seed.sh")]
        if IMAGE:
            # Exercise the pinned image as the fixture owner with no writable
            # mount other than the same private work directory used by the host test.
            command = [
                "docker", "run", "--rm", "--network", "host", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--user", f"{os.getuid()}:{os.getgid()}",
                "--mount", f"type=bind,source={self.root},target={root}",
                "--entrypoint", "/bin/bash",
            ]
            for key, value in env.items():
                command += ["--env", f"{key}={value}"]
            # Unset omitted variables even if the image or Docker proxy config sets them.
            for name in PROXY_ENV:
                for key in (name, name.upper()):
                    if key not in env:
                        command += ["--env", key]
            command += [IMAGE, *args]
        else:
            command = ["bash", *args]
        host_env = {key: value for key, value in os.environ.items() if key.lower() not in PROXY_ENV}
        host_env.pop("OBSR_SEED_ISSUER", None)
        host_env.pop("OBSR_SEED_OBS_UPSTREAM", None)
        host_env.pop("BASH_ENV", None)
        run = subprocess.run(command, env=host_env | env if not IMAGE else host_env,
                             capture_output=True, text=True, timeout=25, check=False)
        output = run.stdout + run.stderr
        self.assertFalse(any(value in output for value in CREDENTIALS), "seed logs contain credentials")
        self.assertFalse(self.state.errors, self.state.errors)
        if expected is None:
            self.assertEqual(run.returncode, 0, output)
        else:
            self.assertNotEqual(run.returncode, 0, output)
            self.assertIn(expected, output)
        return run.stdout

    def test_token_endpoint_defaults_and_override(self):
        custom = "https://oidc.example.invalid/realms/custom"
        for issuer, target in ((None, STAGING_ISSUER), ("", STAGING_ISSUER), (custom + "/", custom)):
            with self.subTest(issuer=issuer):
                self.seed(issuer=issuer, expected_token_url=target + TOKEN_ENDPOINT)

    def test_routes_only_upstream_downloads_through_proxy(self):
        self.server.allowed_prefixes = ("/source/", "/build/")
        issuer = self.serve(allowed_prefixes=(TOKEN_ENDPOINT,))
        proxy = self.serve(ProxyHandler)
        proxy.requests = []

        self.seed(issuer=f"http://127.0.0.1:{issuer.server_port}", proxy=f"http://127.0.0.1:{proxy.server_port}")

        self.assertEqual(proxy.requests, [PROXIED_UPSTREAM + path for path in self.state.upstream])
        self.assertEqual(set(self.state.repo), set(RPM_FILENAMES.values()))
        self.assertEqual(self.state.committed, self.state.expected_sources)

    def test_obs_download_defaults_to_the_public_api_origin(self):
        self.seed(default_obs=True)
        self.assertIn(RPM_ROUTES["libgcc-compat"], self.state.downloads)

    def test_create_sign_stage_commit_then_rerun_without_writes(self):
        output = self.seed()
        self.assertIn("seed: imported 3 base RPM(s)", output)
        self.assertIn(f"seed: created configuration for {BASE_NAME}", output)
        for project in (BASE_NAME, LEAP_NAME, HOME_NAME):
            self.assertIn(f"seed: created project {project}\n", output)
        for project in (LEAP_NAME, HOME_NAME):
            self.assertIn(f"seed: created signing key for {project}\n", output)
        self.assertNotIn(f"seed: created signing key for {BASE_NAME}", output)
        self.assertIn(f"seed: imported sources for {LEAP_NAME}/kernel", output)
        self.assertNotIn(f"{HOME_NAME}/", output)
        self.assertNotIn("no changes", output)
        self.assertEqual(self.state.writes[:len(INITIAL_WRITES)], INITIAL_WRITES)
        self.assertEqual(set(self.state.keys), set(SIGNED_PROJECTS))
        self.assertEqual(set(self.state.repo), set(RPM_FILENAMES.values()))
        self.assertEqual(self.state.downloads[:len(RPM_ROUTES)], list(RPM_ROUTES.values()))
        self.assertEqual(self.state.committed, self.state.expected_sources)
        self.assertEqual([route for method, route in self.state.writes[len(INITIAL_WRITES):] if method == "POST"],
                         list(PACKAGE_ROUTES))
        self.assertGreater(self.state.tokens, 1, "token is only obtained once")
        self.state.writes.clear()
        self.state.downloads.clear()
        output = self.seed()
        self.assertEqual(self.state.writes, [])
        self.assertEqual(self.state.downloads, [])
        self.assertIn("seed: no changes; all seed data already present", output)

    def test_keep_edits_and_other_versions_while_only_filling_gaps(self):
        for retained_rpm in ("gcc-99-1.noarch.rpm", RPM_FILENAMES["gcc"]):
            with self.subTest(retained_rpm=retained_rpm):
                self.state = self.server.state = State()
                self.state.fixtures(self.root)
                self.state.objects.update({p + "/_meta": b"custom project" for p in PROJECTS})
                self.state.objects.update({f"{LEAP}/{pkg}/_meta": b"custom package" for pkg in PACKAGES[:-1]})
                self.state.config = b""  # This is a config revision, not a never-created config.
                self.state.repo = {retained_rpm: b"custom RPM", "libgcc.rpm": b"built alias"}
                self.state.committed = {pkg: {"custom.spec": b"source edits"} for pkg in PACKAGES[:-1]}
                self.state.keys = {LEAP: b"custom Leap key", HOME: b"custom home key"}
                orig_objects = self.state.objects.copy()
                orig_repo = self.state.repo.copy()
                orig_sources = self.state.committed.copy()
                orig_keys = self.state.keys.copy()
                output = self.seed()
                self.assertEqual(self.state.config, b"")
                for path, body in orig_objects.items():
                    self.assertEqual(self.state.objects[path], body)
                for pkg, files in orig_sources.items():
                    self.assertEqual(self.state.committed[pkg], files)
                for filename, data in orig_repo.items():
                    self.assertEqual(self.state.repo[filename], data)
                self.assertEqual(self.state.keys, orig_keys)
                self.assertEqual(self.state.committed["hello"], self.state.expected_sources["hello"])
                self.assertIn("seed: imported 1 base RPM(s)", output)
                self.assertIn(f"seed: imported sources for {LEAP_NAME}/hello", output)
                self.assertEqual(self.state.downloads, [
                    RPM_ROUTES["libgcc-compat"], "/cdn/src/hello.src.rpm",
                ])
                self.assertEqual(self.state.writes, [
                    ("PUT", REPO + "/base.cpio"),
                    ("PUT", LEAP + "/hello/_meta"),
                    ("PUT", LEAP + "/hello/hello.spec"),
                    ("PUT", LEAP + "/hello/patch & fix+.patch"),
                    ("POST", LEAP + "/hello"),
                ])

    def test_only_create_the_missing_signing_key(self):
        self.seed()
        saved_keys = {LEAP: b"custom Leap key", HOME: b"custom home key"}
        for project in SIGNED_PROJECTS:
            with self.subTest(project=project):
                self.state.keys = {route: key for route, key in saved_keys.items() if route != project}
                self.state.writes.clear()
                self.state.downloads.clear()
                output = self.seed()
                self.assertEqual(self.state.writes, [("POST", project)])
                self.assertEqual(self.state.downloads, [])
                self.assertIn(f"seed: created signing key for {PROJECTS[project][0]}\n", output)
                self.assertEqual(set(self.state.keys), set(SIGNED_PROJECTS))
                for route, key in saved_keys.items():
                    if route != project:
                        self.assertEqual(self.state.keys[route], key)

    def test_non_404_signing_key_probe_errors_stop_before_source_import(self):
        for project in SIGNED_PROJECTS:
            before_key = INITIAL_WRITES.index(("POST", project))
            for status in (403, 503):
                with self.subTest(project=project, status=status):
                    self.state = self.server.state = State()
                    self.state.fixtures(self.root)
                    self.state.fail["GET", project + "/_pubkey"] = status
                    self.seed(f"HTTP {status}")
                    self.assertEqual(self.state.writes, INITIAL_WRITES[:before_key])
                    self.assertEqual(set(self.state.keys), {
                        route for method, route in INITIAL_WRITES[:before_key] if method == "POST"
                    })
                    self.assertEqual(self.state.committed, {})
                    self.assertEqual(self.state.downloads, list(RPM_ROUTES.values()))

                    if status == 503:
                        self.state.writes.clear()
                        self.state.downloads.clear()
                        self.seed()
                        remaining = INITIAL_WRITES[before_key:]
                        self.assertEqual(self.state.writes[:len(remaining)], remaining)
                        self.assertEqual(set(self.state.keys), set(SIGNED_PROJECTS))
                        self.assertTrue(all(route.startswith("/cdn/src/") for route in self.state.downloads))
                        self.assertEqual(self.state.committed, self.state.expected_sources)

    def test_resume_after_config_and_source_upload_interruptions(self):
        self.state.fail["PUT", BASE + "/_config"] = 503
        self.seed("HTTP 503")
        self.assertEqual(self.state.writes, [("PUT", BASE + "/_meta")])
        self.assertIsNone(self.state.config)

        self.state.fail["PUT", LEAP + "/glibc/patch & fix+.patch"] = 503
        self.state.writes.clear()
        self.seed("HTTP 503")
        self.assertEqual(self.state.writes, INITIAL_WRITES[1:] + [
            ("PUT", LEAP + "/glibc/_meta"),
            ("PUT", LEAP + "/glibc/glibc.spec"),
        ])
        self.assertEqual(self.state.config, PROJECT_CONFIG)
        self.assertEqual(set(self.state.staged["glibc"]), {"glibc.spec"})
        self.assertEqual(self.state.committed, {})

        self.state.writes.clear()
        self.seed()
        self.assertNotIn(("PUT", LEAP + "/glibc/_meta"), self.state.writes)
        for write in INITIAL_WRITES:
            self.assertNotIn(write, self.state.writes)
        self.assertEqual(self.state.committed, self.state.expected_sources)

    def test_successful_http_commit_negotiation_without_revision_is_failure(self):
        self.state.missing_blobs = True
        self.seed("commitfilelist did not commit glibc")
        self.assertEqual(self.state.committed, {})

    def test_reject_non_success_statuses_and_redirects(self):
        cases = (
            ("POST", TOKEN_ENDPOINT, 302),
            ("GET", BASE + "/_meta", 302),
            ("GET", BASE + "/_meta", 403),
            ("GET", BASE + "/_meta", 500),
            ("PUT", BASE + "/_meta", 404),
            ("GET", RPM_ROUTES["gcc"], 302),
            ("GET", RPM_ROUTES["gcc"], 404),
            ("GET", RPM_ROUTES["libgcc-compat"], 302),
            ("GET", RPM_ROUTES["libgcc-compat"], 404),
        )
        fixture_upstream = self.state.upstream
        for method, path, status in cases:
            with self.subTest(method=method, path=path, status=status):
                self.state = self.server.state = State()
                self.state.upstream = fixture_upstream
                self.state.fail[method, path] = status
                self.seed(f"HTTP {status}")
                self.assertNotIn(("PUT", REPO + "/base.cpio"), self.state.writes)

    def test_reject_mismatched_checksum_before_upload(self):
        for route in (RPM_ROUTES["gcc"], RPM_ROUTES["libgcc-compat"]):
            with self.subTest(route=route):
                self.state = self.server.state = State()
                self.state.fixtures(self.root)
                self.state.upstream[route] = b"wrong bytes"
                self.seed("sha256 mismatch")
                self.assertEqual(self.state.writes, INITIAL_WRITES[:2])
                self.assertEqual(self.state.repo, {})

    def test_retry_after_obs_download_failure(self):
        self.state.fail["GET", RPM_ROUTES["libgcc-compat"]] = 503
        self.seed("HTTP 503")
        self.assertEqual(self.state.downloads, list(RPM_ROUTES.values()))
        self.assertEqual(self.state.writes, INITIAL_WRITES[:2])
        self.assertEqual(self.state.repo, {})

        self.state.writes.clear()
        self.state.downloads.clear()
        self.seed()
        self.assertEqual(self.state.downloads[:len(RPM_ROUTES)], list(RPM_ROUTES.values()))
        self.assertEqual(self.state.writes[:len(INITIAL_WRITES) - 2], INITIAL_WRITES[2:])
        self.assertEqual(set(self.state.repo), set(RPM_FILENAMES.values()))

    def test_reject_unapproved_obs_paths_and_wrong_alias(self):
        cases = (
            (SLFO_REPOSITORY.replace("SUSE:SLFO:1.2", "SUSE:SLFO:1.3") + "/gcc.rpm",
             "invalid locked CDN RPM path"),
            (SLFO_REPOSITORY.replace("x86_64", "aarch64") + "/gcc.rpm",
             "invalid locked CDN RPM path"),
            (f"{SLFO_REPOSITORY}/../gcc.rpm", "invalid base.lock OBS path"),
            (f"{SLFO_REPOSITORY}/other.rpm", "invalid base.lock OBS path"),
        )
        for path, error in cases:
            with self.subTest(path=path):
                self.state = self.server.state = State()
                self.state.fixtures(self.root)
                (self.root / "base.lock").write_text(f"gcc {path} {'0' * 64}\n")
                self.seed(error)
                self.assertEqual(self.state.writes, INITIAL_WRITES[:2])
                self.assertEqual(self.state.downloads, [])

    def test_reject_obs_paths_in_source_lock(self):
        (self.root / "sources.lock").write_text(
            f"glibc {SLFO_REPOSITORY}/glibc.rpm {'0' * 64} glibc.spec\n"
        )
        self.seed("invalid locked CDN RPM path")
        self.assertEqual(self.state.downloads, list(RPM_ROUTES.values()))
        self.assertEqual(self.state.writes, INITIAL_WRITES + [("PUT", LEAP + "/glibc/_meta")])

    def test_reject_invalid_bearer_header(self):
        self.state.invalid_token = True
        self.seed("invalid OIDC token response")
        self.assertEqual(self.state.writes, [])

    def test_missing_or_empty_secret_does_not_contact_issuer(self):
        secret = self.root / "client-secret"
        secret.unlink()
        for exists in (False, True):
            with self.subTest(secret_exists=exists):
                if exists:
                    secret.touch()
                self.seed("missing OIDC client secret file")
                self.assertEqual(self.state.tokens, 0)
                self.assertEqual(self.state.writes, [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--seed-image", help="run seed.sh inside this clean-deploy image")
    args, unittest_args = parser.parse_known_args()
    IMAGE = args.seed_image
    unittest.main(argv=[__file__, *unittest_args])
