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
SLFO_NAME = "SUSE:SLFO:1.2"
BACKPORTS_NAME = "openSUSE:Backports:SLE-16.0"
LEAP_NAME = "openSUSE:Leap:16.0"
VERIFY_NAME = "openSUSE:Leap:16.0:Verify"
HOME_NAME = "home:admin"
SLFO = f"/source/{SLFO_NAME}"
BACKPORTS = f"/source/{BACKPORTS_NAME}"
LEAP = f"/source/{LEAP_NAME}"
HOME = f"/source/{HOME_NAME}"
PROJECTS = {
    SLFO: (SLFO_NAME, "disable", (), {}),
    BACKPORTS: (BACKPORTS_NAME, "disable", (SLFO_NAME,), {"rebuild": "local"}),
    LEAP: (LEAP_NAME, "enable", (BACKPORTS_NAME, SLFO_NAME), {"rebuild": "local"}),
    HOME: (HOME_NAME, None, (LEAP_NAME,), {}),
}
CONFIG_FILES = {
    SLFO: "slfo.prjconf",
    BACKPORTS: "backports.prjconf",
    LEAP: "prjconf",
}
PROJECT_CONFIGS = {project: (SEED / path).read_bytes() for project, path in CONFIG_FILES.items()}
FINGERPRINT = "0123456789ABCDEF0123456789ABCDEF01234567"
DIGEST = "ab" * 32
MISSING_KEY = {"status": "missing-own-key"}
MISSING_CERT = {"status": "missing-certificate", "fingerprint": FINGERPRINT}
READY = {"status": "ready", "fingerprint": FINGERPRINT, "certificate_sha256": DIGEST}
INIT = ("--init-pesign", "--exclusive-write-window")
SUPPLEMENT = ("--supplement-pesign", "--exclusive-write-window")
REPOS = {name: f"/build/{name}/standard/x86_64/_repository" for name in (SLFO_NAME, BACKPORTS_NAME)}
PACKAGES = ("glibc", "kernel", "zlib", "gawk", "hello")
PACKAGE_ROUTES = {f"{LEAP}/{pkg}": pkg for pkg in PACKAGES}
INITIAL_WRITES = [
    ("PUT", SLFO + "/_meta"),
    ("PUT", SLFO + "/_config"),
    ("PUT", REPOS[SLFO_NAME] + "/base.cpio"),
    ("PUT", BACKPORTS + "/_meta"),
    ("PUT", BACKPORTS + "/_config"),
    ("PUT", REPOS[BACKPORTS_NAME] + "/base.cpio"),
    ("PUT", LEAP + "/_meta"),
    ("PUT", LEAP + "/_config"),
    ("PUT", HOME + "/_meta"),
    ("POST", HOME),
]
TOKEN_ENDPOINT = "/protocol/openid-connect/token"
STAGING_ISSUER = "http://keycloak-obsr-staging.obsr-staging.svc:8080/realms/obsr-staging"
CLIENT_SECRET = "fixture-client-secret+a&b=c"
STAGING_API = "http://obsr-api.obsr-staging.svc:8080"
TOKEN_PREFIX = "fixture.oidc.access-token"
CREDENTIALS = (CLIENT_SECRET, quote(CLIENT_SECRET, safe=""), TOKEN_PREFIX)
PROXY_ENV = ("http_proxy", "https_proxy", "no_proxy", "all_proxy")
PROXIED_UPSTREAM = "http://seed-upstream.invalid"
OBS_ORIGIN = "https://api.opensuse.org"
# Equal aliases across owners intentionally have different contents.
RPM_ROWS = (
    (SLFO_NAME, "gcc"),
    (SLFO_NAME, "libgcc"),
    (BACKPORTS_NAME, "gcc"),
    (BACKPORTS_NAME, "libgcc-compat"),
)


def rpm_route(owner, name):
    return f"/obs/public{REPOS[owner]}/{name}.rpm"


RPM_ROUTES = [rpm_route(*row) for row in RPM_ROWS]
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
        self.configs = {}  # b"" is a deliberate, versioned deletion.
        self.repos = {}
        self.repo_probes = []
        self.keys = {}
        self.missing_key_probes = set()
        self.fallback_owner = None
        self.fallback_key = None
        self.leap_owner = LEAP_NAME
        self.leap_fingerprint = FINGERPRINT
        self.drop_create_response = False
        self.keyinfo_reads = 0
        self.committed = {}
        self.staged = {}
        self.writes = []
        self.downloads = []
        self.tokens = 0
        self.last_download_token = 0
        self.upstream = {}
        self.expected_rpms = {}
        self.expected_sources = {}
        self.fail = {}
        self.errors = []
        self.missing_blobs = False
        self.invalid_token = False

    def fixtures(self, root):
        def lock_source(name, path, data, spec):
            self.upstream["/cdn/" + path] = data
            return f"{name} {path} {hashlib.sha256(data).hexdigest()} {spec}"

        base_rows = []
        for owner, name in RPM_ROWS:
            route = rpm_route(owner, name)
            binary = rpm({"binary": f"{owner}/{name}".encode()})
            self.upstream[route] = binary
            self.expected_rpms.setdefault(owner, {})[f"{name}.rpm"] = binary
            base_rows.append(f"{owner} {name} {route.removeprefix('/obs/')} {hashlib.sha256(binary).hexdigest()}")
        source_rows = []
        for pkg in PACKAGES:
            spec = f"{pkg}.spec" if pkg != "kernel" else "kernel-default.spec"
            recipe = f"Name: {pkg}\nVersion: 1\n".encode()
            files = {spec: recipe, "patch & fix+.patch": b"patch\n"}
            self.expected_sources[pkg] = files
            if pkg == "kernel":
                source_rows.append(lock_source(
                    pkg, "src/kernel-source.src.rpm",
                    rpm({"kernel-source.spec": b"wrong recipe\n", "patch & fix+.patch": b"patch\n"}), "-"
                ))
                data = rpm({spec: recipe})
                filename = "kernel-default.nosrc.rpm"
            else:
                data = rpm(files)
                filename = f"{pkg}.src.rpm"
            source_rows.append(lock_source(pkg, f"src/{filename}", data, spec))

        for name, rows in (("base.lock", base_rows), ("sources.lock", source_rows)):
            (root / name).write_text("# pinned fixtures\n\n" + "\n".join(rows) + "\n")
        for name in ("seed.sh", "pesign-preflight.sh", "slfo.xml", "backports.xml",
                     "leap.xml", "home.xml", *CONFIG_FILES.values()):
            shutil.copyfile(SEED / name, root / name)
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
            if target.endswith("/_project"):
                project = target.removesuffix("/_project")
                assert project in PROJECT_CONFIGS and project + "/_meta" in self.objects
                configured = project in self.configs
            else:
                assert target + "/_meta" in self.objects
                configured = PACKAGE_ROUTES[target] in self.committed
            rev = '<revision rev="1"><comment>present</comment></revision>' if configured else ""
            return 200, f"<revisionlist>\n{rev}\n</revisionlist>".encode()
        if route in REPOS.values():
            owner = route.split("/")[2]
            assert not query and f"/source/{owner}" in self.configs
            self.repo_probes.append(owner)
            root = ET.Element("binarylist")
            for name in self.repos.get(owner, {}):
                ET.SubElement(root, "binary", {"filename": name, "size": "1", "mtime": "42"})
            return 200, ET.tostring(root)
        if route.endswith("/_pubkey"):
            project = route.removesuffix("/_pubkey")
            assert project == HOME and project + "/_meta" in self.objects
            assert not query
            if project in self.keys:
                return 200, self.keys[project]
            self.missing_key_probes.add(project)
            return 404, b""
        if route == LEAP + "/_keyinfo":
            assert LEAP + "/_meta" in self.objects and not query
            self.keyinfo_reads += 1
            own = LEAP in self.keys
            owner = self.leap_owner if own else self.fallback_owner
            fingerprint = self.leap_fingerprint if own else self.fallback_key
            keyinfo = ET.Element("keyinfo", {"project": owner} if owner else {})
            if fingerprint is not None:
                pubkey = ET.SubElement(keyinfo, "pubkey", {"fingerprint": fingerprint.lower()})
                pubkey.text = "public key armor"
            return 200, ET.tostring(keyinfo, short_empty_elements=not fingerprint)
        raise AssertionError(f"unexpected GET {route}")

    @staticmethod
    def check_project(project, tree):
        name, flag, parents, attributes = PROJECTS[project]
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
        assert repo.attrib == {"name": "standard", **attributes}
        assert [child.tag for child in repo] == ["path"] * len(parents) + ["arch"]
        arch = repo.find("arch")
        assert arch.text == "x86_64" and not arch.attrib and not len(arch)
        for path, parent in zip(repo.findall("path"), parents, strict=True):
            assert path.attrib == {"project": parent, "repository": "standard"} and not len(path)

    def require_home_key(self):
        assert HOME in self.keys, "source write before home signing key"

    def write(self, method, route, query, body):
        if method == "PUT" and route.endswith("/_meta"):
            assert not query and route not in self.objects, f"invalid metadata write to {route}"
            target = route.removesuffix("/_meta")
            tree = ET.fromstring(body)
            if target in PROJECTS:
                self.check_project(target, tree)
            else:
                self.require_home_key()
                assert tree.tag == "package" and tree.attrib == {
                    "name": PACKAGE_ROUTES[target], "project": LEAP_NAME
                }
            self.objects[route] = body
            return 201, b'<status code="ok"/>'
        if method == "PUT" and route.endswith("/_config"):
            project = route.removesuffix("/_config")
            assert not query and project + "/_meta" in self.objects and project not in self.configs
            assert body == PROJECT_CONFIGS[project]
            self.configs[project] = body
            return 204, b""
        if method == "PUT" and route.endswith("/base.cpio"):
            owner = route.split("/")[2]
            assert route == REPOS[owner] + "/base.cpio"
            assert not query, "batch must not wipe existing RPMs"
            assert f"/source/{owner}" in self.configs
            assert self.tokens > self.last_download_token, "stale token after RPM downloads"
            files = read_cpio(body)
            assert files, "empty repository archive"
            repo = self.repos.setdefault(owner, {})
            expected = self.expected_rpms[owner]
            for filename, contents in files.items():
                assert filename not in repo, "overwriting repository RPM"
                assert contents == expected[filename]
            repo.update(files)
            return 200, b'<status code="ok"/>'
        if method == "POST" and route in (HOME, LEAP):
            assert query == {"cmd": ["createkey"]} and route not in self.keys
            assert route + "/_meta" in self.objects
            if route == HOME:
                self.missing_key_probes.remove(route)
            else:
                assert self.keyinfo_reads == 1, "createkey without checking Leap lineage"
            self.keys[route] = f"public key for {route}".encode()
            if route == LEAP and self.drop_create_response:
                return None, b""
            return 200, b'<status code="ok"/>'
        if route.startswith(LEAP + "/"):
            package, _, name = route.removeprefix(LEAP + "/").partition("/")
            target = f"{LEAP}/{package}"
            self.require_home_key()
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
        if status is None:
            self.close_connection = True
            return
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

    def test_binary_lock_pins_the_exact_obs_alias_for_each_owner(self):
        owners = set()
        seen = set()
        for owner, name, path, sha in self.rows("base.lock"):
            self.assertIn(owner, REPOS)
            self.assertRegex(name, r"^[A-Za-z0-9._+-]+$")
            self.assertNotIn((owner, name), seen)
            self.assertRegex(sha, r"^[a-f0-9]{64}$")
            self.assertEqual(path, f"public{REPOS[owner]}/{name}.rpm")
            owners.add(owner)
            seen.add((owner, name))
        self.assertEqual(owners, REPOS.keys(), "missing binary seed layer")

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

    def reset_state(self):
        self.state = self.server.state = State()
        self.state.fixtures(self.root)

    def serve(self, handler=Handler, *, allowed_prefixes=()):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.state = self.state
        server.allowed_prefixes = allowed_prefixes
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def preflight_fixtures(self, reports):
        (self.root / "reports").write_text("".join(
            (report if isinstance(report, str) else json.dumps(report)) + "\n"
            for report in reports
        ))
        (self.root / "probe-count").write_text("0\n")
        (self.root / "probe-objects").write_text("")
        volumes = [
            {"name": "config", "configMap": {"name": "obsr-dispatcher-config"}},
            {"name": "database", "secret": {"secretName": "obsr-database"}},
            *({"name": name, "secret": {"secretName": name}} for name in
              ("capability-signing", "redis", "signer-kek", "obsr-staging-seed-oidc")),
        ]
        mounts = [{"name": volume["name"], "mountPath": f"/etc/obsr/secrets/{volume['name']}",
                   "readOnly": True} for volume in volumes]
        mounts[0].update(mountPath="/etc/obsr/dispatcher.yaml", subPath="dispatcher.yaml")
        deployment = {
            "kind": "Deployment",
            "metadata": {"name": "obsr-dispatcher", "namespace": "obsr-staging"},
            "spec": {"template": {
                "metadata": {"labels": {"app.kubernetes.io/component": "dispatcher"}},
                "spec": {
                    "automountServiceAccountToken": True,
                    "securityContext": {"runAsNonRoot": True},
                    "containers": [{
                        "name": "dispatcher", "image": "registry.example/obsr-backend:fixture",
                        "imagePullPolicy": "IfNotPresent", "command": ["obsr-backend"],
                        "args": ["dispatcher", "--config", "/etc/obsr/dispatcher.yaml"],
                        "volumeMounts": mounts,
                        "securityContext": {"allowPrivilegeEscalation": False},
                    }],
                    "volumes": volumes,
                },
            }},
        }
        (self.root / "dispatcher.json").write_text(json.dumps(deployment))
        (self.root / "dispatcher-config.json").write_text(json.dumps({
            "kind": "ConfigMap",
            "metadata": {"name": "obsr-dispatcher-config", "namespace": "obsr-staging"},
            "data": {"dispatcher.yaml": "database:\n  url: postgresql://fixture\n"},
        }))
        (self.root / "kubectl-fixture.sh").write_text("""\
kubectl() {
    [[ $1 == -n && $2 == obsr-staging ]] || return 91
    shift 2
    case "$1 $2" in
        'get deployment') cat "$HOME/dispatcher.json" ;;
        'auth can-i') [[ "$*" != *"${DENIED_PERMISSION:-not-a-permission}"* ]] ;;
        'create -f')
            local object name
            object=$(jq -c .) || return 92
            printf '%s\\n' "$object" >> "$HOME/probe-objects"
            name=$(jq -r '.metadata.name // "obsr-pesign-preflight-fixture"' <<< "$object")
            jq -nc --arg name "$name" '{metadata: {name: $name, uid: "job-fixture-uid"}}'
            ;;
        'wait --for=condition=complete') [[ -z ${FAIL_JOB:-} ]] ;;
        logs\\ job/*)
            local count
            count=$(<"$HOME/probe-count")
            printf '%s\\n' "$((++count))" > "$HOME/probe-count"
            sed -n "${count}p" "$HOME/reports"
            ;;
        *) return 93 ;;
    esac
}
sleep() { [[ $# == 1 && $1 == 5 ]]; }
curl() {
    local target=${!#}
    case "$target" in
        http://obsr-api.obsr-staging.svc:8080/*)
            command curl "${@:1:$#-1}" "$FIXTURE_API${target#http://obsr-api.obsr-staging.svc:8080}" ;;
        *) command curl "$@" ;;
    esac
}
""")

    def probe_objects(self):
        return [json.loads(line) for line in (self.root / "probe-objects").read_text().splitlines()]

    def leap_exists(self):
        self.state.objects[LEAP + "/_meta"] = (SEED / "leap.xml").read_bytes()

    def run_preflight(self, *options, **env):
        return subprocess.run(["bash", str(self.root / "pesign-preflight.sh"), *options],
                              env=os.environ | {"HOME": str(self.root),
                                                "BASH_ENV": str(self.root / "kubectl-fixture.sh")} | env,
                              text=True, capture_output=True, timeout=10, check=False)

    def seed(self, expected=None, *, issuer="fixture", expected_token_url=None,
             proxy=None, default_obs=False, options=(), reports=None):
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
        if reports is not None:
            self.preflight_fixtures(reports)
            env["BASH_ENV"] = str(root / "kubectl-fixture.sh")
            env["FIXTURE_API"] = url
            env["OBSR_SEED_API"] = STAGING_API
        if expected_token_url is not None or default_obs:
            # Check the complete default URLs before forwarding to loopback.
            (self.root / "curl-fixture.sh").write_text("""\
curl() {
    local target=${!#}
    case "$target" in
        "$EXPECTED_TOKEN_URL")
            command curl "${@:1:$#-1}" "$FIXTURE_TOKEN_URL" ;;
        "$EXPECTED_OBS_ORIGIN"/public/build/*)
            command curl "${@:1:$#-1}" "$FIXTURE_OBS_ORIGIN${target#"$EXPECTED_OBS_ORIGIN"}" ;;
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
                "EXPECTED_OBS_ORIGIN": OBS_ORIGIN if default_obs else "",
                "FIXTURE_OBS_ORIGIN": url + "/obs",
            })
        args = ["-x", str(root / "seed.sh"), *options]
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
        self.assertEqual(self.state.repos, self.state.expected_rpms)
        self.assertEqual(self.state.committed, self.state.expected_sources)

    def test_obs_download_defaults_to_the_public_api_origin(self):
        self.seed(default_obs=True)
        self.assertEqual([route for route in self.state.downloads if route.startswith("/obs/")], RPM_ROUTES)

    def test_default_seed_preserves_home_signing_without_leap_createkey(self):
        output = self.seed()
        for project in (SLFO_NAME, BACKPORTS_NAME, LEAP_NAME, HOME_NAME):
            self.assertIn(f"seed: created project {project}\n", output)
        self.assertIn(f"seed: created signing key for {HOME_NAME}\n", output)
        self.assertIn(f"seed: imported sources for {LEAP_NAME}/kernel", output)
        self.assertNotIn(f"{HOME_NAME}/", output)
        self.assertNotIn("no changes", output)
        self.assertEqual(self.state.writes[:len(INITIAL_WRITES)], INITIAL_WRITES)
        self.assertEqual(set(self.state.keys), {HOME})
        self.assertEqual(self.state.configs, PROJECT_CONFIGS)
        self.assertEqual(self.state.repos, self.state.expected_rpms)
        self.assertEqual(self.state.repo_probes, list(REPOS))
        self.assertEqual(self.state.downloads[:len(RPM_ROUTES)], RPM_ROUTES)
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
        for retained_rpm in ("gcc-99-1.noarch.rpm", "gcc.rpm"):
            with self.subTest(retained_rpm=retained_rpm):
                self.reset_state()
                self.state.objects.update({p + "/_meta": b"custom project" for p in PROJECTS})
                self.state.objects.update({f"{LEAP}/{pkg}/_meta": b"custom package" for pkg in PACKAGES[:-1]})
                self.state.configs = {SLFO: b"", LEAP: b"custom Leap config"}
                orig_slfo = {retained_rpm: b"custom RPM", "libgcc.rpm": b"built alias"}
                self.state.repos[SLFO_NAME] = orig_slfo.copy()
                self.state.committed = {pkg: {"custom.spec": b"source edits"} for pkg in PACKAGES[:-1]}
                self.state.keys = {LEAP: b"custom Leap key", HOME: b"custom home key"}
                orig_objects = self.state.objects.copy()
                orig_sources = self.state.committed.copy()
                orig_keys = self.state.keys.copy()
                output = self.seed()
                self.assertEqual(self.state.configs, {
                    SLFO: b"", BACKPORTS: PROJECT_CONFIGS[BACKPORTS], LEAP: b"custom Leap config",
                })
                for path, body in orig_objects.items():
                    self.assertEqual(self.state.objects[path], body)
                for pkg, files in orig_sources.items():
                    self.assertEqual(self.state.committed[pkg], files)
                self.assertEqual(self.state.repos, {
                    SLFO_NAME: orig_slfo,
                    BACKPORTS_NAME: self.state.expected_rpms[BACKPORTS_NAME],
                })
                self.assertEqual(self.state.keys, orig_keys)
                self.assertEqual(self.state.committed["hello"], self.state.expected_sources["hello"])
                self.assertIn(f"seed: imported sources for {LEAP_NAME}/hello", output)
                self.assertEqual(self.state.downloads, [
                    rpm_route(BACKPORTS_NAME, "gcc"), rpm_route(BACKPORTS_NAME, "libgcc-compat"),
                    "/cdn/src/hello.src.rpm",
                ])
                self.assertEqual(self.state.writes, [
                    ("PUT", BACKPORTS + "/_config"),
                    ("PUT", REPOS[BACKPORTS_NAME] + "/base.cpio"),
                    ("PUT", LEAP + "/hello/_meta"),
                    ("PUT", LEAP + "/hello/hello.spec"),
                    ("PUT", LEAP + "/hello/patch & fix+.patch"),
                    ("POST", LEAP + "/hello"),
                ])

    def test_only_create_the_missing_home_signing_key(self):
        self.seed()
        self.state.keys = {LEAP: b"custom Leap key"}
        self.state.writes.clear()
        self.state.downloads.clear()
        output = self.seed()
        self.assertEqual(self.state.writes, [("POST", HOME)])
        self.assertEqual(self.state.downloads, [])
        self.assertIn(f"seed: created signing key for {HOME_NAME}\n", output)
        self.assertEqual(self.state.keys[LEAP], b"custom Leap key")

    def test_authorized_init_creates_leap_key_before_import_and_does_not_rotate_it(self):
        self.seed(options=INIT, reports=[MISSING_KEY, MISSING_KEY, READY])
        leap_post = self.state.writes.index(("POST", LEAP))
        self.assertEqual(self.state.writes[leap_post - 1], ("PUT", LEAP + "/_config"))
        self.assertLess(leap_post, self.state.writes.index(("PUT", LEAP + "/kernel/_meta")))
        self.state.writes.clear()
        self.seed(options=INIT, reports=[READY])
        self.assertEqual(self.state.writes, [])
        self.assertEqual(self.state.keyinfo_reads, 2)

    def test_failed_init_stops_before_source_import(self):
        self.seed("pesign preflight failed", options=INIT, reports=["not a valid certificate"])
        self.assertEqual(self.state.writes, INITIAL_WRITES[:-2])
        self.assertEqual(self.state.committed, {})

    def test_supplement_requires_window_and_hardcodes_target(self):
        for options in (("--supplement-pesign",), ("--init-pesign",), SUPPLEMENT + (HOME_NAME,)):
            with self.subTest(options=options):
                self.seed("exclusive-write-window", options=options)
                self.assertEqual(self.state.tokens, 0)
                self.assertEqual(self.state.writes, [])
        self.seed("missing target project", options=SUPPLEMENT, reports=[])
        self.assertEqual(self.probe_objects(), [])
        self.state.tokens = 0
        self.seed("requires the Staging in-cluster API", options=SUPPLEMENT)
        self.assertEqual(self.state.tokens, 0)

    def test_supplement_handles_inherited_and_global_keys_and_a_lost_response(self):
        for fallback in ("openSUSE:Leap", None):
            with self.subTest(fallback=fallback):
                self.reset_state()
                self.leap_exists()
                self.state.fallback_owner = fallback
                self.state.fallback_key = "B" * 40
                self.state.drop_create_response = True
                output = self.seed(options=SUPPLEMENT, reports=[MISSING_KEY, MISSING_KEY, MISSING_CERT, READY])
                self.assertIn(f"fingerprint={FINGERPRINT} certificate_sha256={DIGEST}", output)
                self.assertEqual(self.state.writes, [("POST", LEAP)])
                self.assertEqual(self.state.keyinfo_reads, 2)
                self.assertEqual(self.state.downloads, [])

    def test_supplement_stops_on_conflicting_lineage_ownership_or_permissions(self):
        for owner, status, second_report, error in (
            (LEAP_NAME, None, None, "_keyinfo ownership disagrees"),
            ("unrelated", None, None, "_keyinfo ownership disagrees"),
            (None, 403, None, "HTTP 403"),
            (None, None, READY, "key changed before createkey"),
        ):
            with self.subTest(owner=owner, status=status, second_report=second_report):
                self.reset_state()
                self.leap_exists()
                self.state.fallback_owner = owner
                if owner:
                    self.state.fallback_key = FINGERPRINT
                if status:
                    self.state.fail["GET", LEAP + "/_keyinfo"] = status
                self.seed(error, options=SUPPLEMENT,
                          reports=[MISSING_KEY] + ([second_report] if second_report else []))
                self.assertEqual(self.state.writes, [])

    def test_supplement_does_not_retry_unconfirmed_create(self):
        self.leap_exists()
        self.state.fail["POST", LEAP] = 503
        self.seed("not retrying", options=SUPPLEMENT, reports=[MISSING_KEY] * 3)
        self.assertEqual(len(self.probe_objects()), 3)
        self.assertEqual(self.state.writes, [])
        self.assertNotIn(LEAP, self.state.keys)

    def test_supplement_rechecks_api_after_create(self):
        self.leap_exists()
        self.state.leap_fingerprint = "B" * 40
        self.seed("fingerprint disagrees after createkey", options=SUPPLEMENT,
                  reports=[MISSING_KEY, MISSING_KEY, READY])
        self.assertEqual(self.state.writes, [("POST", LEAP)])

    def test_supplement_does_not_rotate_existing_key_while_waiting_for_certificate(self):
        for reports, expected in (
            ([MISSING_CERT, READY], None),
            ([MISSING_CERT] * 7, "certificate backfill did not complete"),
            ([MISSING_CERT, READY | {"fingerprint": "B" * 40}], "key changed during pesign"),
        ):
            with self.subTest(expected=expected):
                self.reset_state()
                self.leap_exists()
                self.state.keys[LEAP] = b"existing Leap key"
                self.seed(expected, options=SUPPLEMENT, reports=reports)
                self.assertEqual(self.state.writes, [])
                self.assertEqual(self.state.keyinfo_reads, 0)
                self.assertEqual(self.state.keys[LEAP], b"existing Leap key")

    def test_read_only_candidate_probe_is_isolated_and_uses_rendered_image_and_config(self):
        self.preflight_fixtures([READY])
        probe = self.run_preflight(str(self.root / "dispatcher.json"), str(self.root / "dispatcher-config.json"))
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertEqual(json.loads(probe.stdout), READY)
        job, config = self.probe_objects()
        self.assertEqual(config["metadata"]["name"], job["metadata"]["name"])
        self.assertNotEqual(config["metadata"]["name"], "obsr-dispatcher-config")
        self.assertEqual(config["metadata"]["ownerReferences"][0]["uid"], "job-fixture-uid")
        self.assertEqual(config["data"], {"dispatcher.yaml": "database:\n  url: postgresql://fixture\n"})
        template = job["spec"]["template"]
        self.assertNotEqual(template["metadata"]["labels"]["app.kubernetes.io/component"], "dispatcher")
        pod = template["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual({volume["name"] for volume in pod["volumes"]}, {"config", "database"})
        self.assertEqual(pod["volumes"][0]["configMap"]["name"], config["metadata"]["name"])
        container, = pod["containers"]
        self.assertEqual(container["image"], "registry.example/obsr-backend:fixture")
        self.assertEqual(container["args"][-2:], ["--pesign-preflight", LEAP_NAME])
        self.assertEqual({mount["name"] for mount in container["volumeMounts"]}, {"config", "database"})

    def test_verify_probe_uses_verify_project_in_live_and_candidate_jobs(self):
        candidate = (str(self.root / "dispatcher.json"), str(self.root / "dispatcher-config.json"))
        for paths, kinds in (((), ["Job"]), (candidate, ["Job", "ConfigMap"])):
            with self.subTest(candidate=bool(paths)):
                self.preflight_fixtures([READY])
                probe = self.run_preflight("--verify", *paths)
                self.assertEqual(probe.returncode, 0, probe.stderr)
                self.assertEqual(json.loads(probe.stdout), READY)
                created = self.probe_objects()
                self.assertEqual([obj["kind"] for obj in created], kinds)
                container, = created[0]["spec"]["template"]["spec"]["containers"]
                self.assertEqual(container["command"], ["obsr-backend"])
                self.assertEqual(container["args"], [
                    "dispatcher", "--config", "/etc/obsr/dispatcher.yaml", "--pesign-preflight", VERIFY_NAME,
                ])

    def test_probe_rejects_unsupported_selection_without_creating_a_job(self):
        self.preflight_fixtures([READY])
        deployment = str(self.root / "dispatcher.json")
        config = str(self.root / "dispatcher-config.json")
        for options in (
            ("--unknown", deployment, config),
            (VERIFY_NAME, deployment, config),
            (deployment, "--verify"),
            (deployment, config, "--verify"),
            ("--verify", "--verify"),
            ("--verify", deployment),
            ("--verify", "--check-permissions"),
            ("--check-permissions", deployment),
        ):
            with self.subTest(options=options):
                probe = self.run_preflight(*options)
                self.assertNotEqual(probe.returncode, 0)
                self.assertEqual(probe.stdout, "")
                self.assertIn("usage:", probe.stderr)
                self.assertEqual(self.probe_objects(), [])

    def test_probe_hides_failed_or_malformed_report_and_checks_permissions_read_only(self):
        self.preflight_fixtures([READY, json.dumps(READY) + " " + json.dumps(MISSING_KEY), CLIENT_SECRET])
        unavailable = self.run_preflight(FAIL_JOB="true")
        self.assertNotEqual(unavailable.returncode, 0)
        self.assertEqual(unavailable.stdout, "")
        self.assertEqual(self.run_preflight().returncode, 0)
        for _ in range(2):
            malformed = self.run_preflight()
            self.assertNotEqual(malformed.returncode, 0)
            self.assertEqual(malformed.stdout, "")
            self.assertNotIn(CLIENT_SECRET, malformed.stderr)
        created = self.probe_objects()
        self.assertTrue(all(obj["kind"] == "Job" for obj in created))
        for job in created:
            container, = job["spec"]["template"]["spec"]["containers"]
            self.assertEqual(container["args"][-2:], ["--pesign-preflight", LEAP_NAME])
        allowed = self.run_preflight("--check-permissions")
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        denied = self.run_preflight("--check-permissions", DENIED_PERMISSION="--subresource=log")
        self.assertNotEqual(denied.returncode, 0)
        self.assertIn("pods --subresource=log", denied.stderr)
        self.assertEqual(self.probe_objects(), created)

    def test_non_404_home_signing_key_probe_errors_stop_before_source_import(self):
        for status in (403, 503):
            with self.subTest(status=status):
                self.reset_state()
                self.state.fail["GET", HOME + "/_pubkey"] = status
                self.seed(f"HTTP {status}")
                self.assertEqual(self.state.writes, INITIAL_WRITES[:-1])
                self.assertEqual(self.state.keys, {})
                self.assertEqual(self.state.committed, {})
                self.assertEqual(self.state.downloads, RPM_ROUTES)

                if status == 503:
                    self.state.writes.clear()
                    self.state.downloads.clear()
                    self.seed()
                    self.assertEqual(self.state.writes[0], ("POST", HOME))
                    self.assertEqual(set(self.state.keys), {HOME})
                    self.assertTrue(all(route.startswith("/cdn/src/") for route in self.state.downloads))
                    self.assertEqual(self.state.committed, self.state.expected_sources)

    def test_resume_after_config_and_source_upload_interruptions(self):
        backports_config = ("PUT", BACKPORTS + "/_config")
        before_config = INITIAL_WRITES.index(backports_config)
        self.state.fail[backports_config] = 503
        self.seed("HTTP 503")
        self.assertEqual(self.state.writes, INITIAL_WRITES[:before_config])
        self.assertEqual(self.state.configs, {SLFO: PROJECT_CONFIGS[SLFO]})
        self.assertEqual(self.state.repos, {SLFO_NAME: self.state.expected_rpms[SLFO_NAME]})

        self.state.fail["PUT", LEAP + "/glibc/patch & fix+.patch"] = 503
        self.state.writes.clear()
        self.seed("HTTP 503")
        self.assertEqual(self.state.writes, INITIAL_WRITES[before_config:] + [
            ("PUT", LEAP + "/glibc/_meta"),
            ("PUT", LEAP + "/glibc/glibc.spec"),
        ])
        self.assertEqual(self.state.configs, PROJECT_CONFIGS)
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
        before_slfo_import = INITIAL_WRITES.index(("PUT", REPOS[SLFO_NAME] + "/base.cpio"))
        before_backports_import = INITIAL_WRITES.index(("PUT", REPOS[BACKPORTS_NAME] + "/base.cpio"))
        cases = (
            ("POST", TOKEN_ENDPOINT, 302, 0),
            ("GET", SLFO + "/_meta", 302, 0),
            ("GET", SLFO + "/_meta", 403, 0),
            ("GET", SLFO + "/_meta", 500, 0),
            ("PUT", SLFO + "/_meta", 404, 0),
            ("GET", rpm_route(SLFO_NAME, "gcc"), 302, before_slfo_import),
            ("GET", rpm_route(SLFO_NAME, "gcc"), 404, before_slfo_import),
            ("GET", rpm_route(BACKPORTS_NAME, "libgcc-compat"), 302, before_backports_import),
            ("GET", rpm_route(BACKPORTS_NAME, "libgcc-compat"), 404, before_backports_import),
        )
        for method, path, status, before_failure in cases:
            with self.subTest(method=method, path=path, status=status):
                self.reset_state()
                self.state.fail[method, path] = status
                self.seed(f"HTTP {status}")
                self.assertEqual(self.state.writes, INITIAL_WRITES[:before_failure])

    def test_reject_mismatched_checksum_without_uploading_the_failed_batch(self):
        for owner, package, imported in (
            (SLFO_NAME, "libgcc", ()),
            (BACKPORTS_NAME, "libgcc-compat", (SLFO_NAME,)),
        ):
            with self.subTest(owner=owner):
                self.reset_state()
                route = rpm_route(owner, package)
                self.state.upstream[route] = b"wrong bytes"
                self.seed(f"sha256 mismatch for {route.removeprefix('/obs/')}")
                before_import = INITIAL_WRITES.index(("PUT", REPOS[owner] + "/base.cpio"))
                self.assertEqual(self.state.writes, INITIAL_WRITES[:before_import])
                self.assertEqual(self.state.repos, {prior: self.state.expected_rpms[prior] for prior in imported})
                self.assertEqual(self.state.downloads, RPM_ROUTES[:RPM_ROUTES.index(route) + 1])

    def test_retry_after_obs_download_failure(self):
        self.state.fail["GET", rpm_route(BACKPORTS_NAME, "libgcc-compat")] = 503
        self.seed("HTTP 503")
        self.assertEqual(self.state.downloads, RPM_ROUTES)
        before_import = INITIAL_WRITES.index(("PUT", REPOS[BACKPORTS_NAME] + "/base.cpio"))
        self.assertEqual(self.state.writes, INITIAL_WRITES[:before_import])
        self.assertEqual(self.state.repos, {SLFO_NAME: self.state.expected_rpms[SLFO_NAME]})

        self.state.writes.clear()
        self.state.downloads.clear()
        self.seed()
        self.assertEqual([route for route in self.state.downloads if route.startswith("/obs/")], [
            rpm_route(BACKPORTS_NAME, "gcc"), rpm_route(BACKPORTS_NAME, "libgcc-compat"),
        ])
        remaining = INITIAL_WRITES[before_import:]
        self.assertEqual(self.state.writes[:len(remaining)], remaining)
        self.assertEqual(self.state.repos, self.state.expected_rpms)

    def test_reject_wrong_binary_owners_and_aliases_before_seed_writes(self):
        slfo_path = f"public{REPOS[SLFO_NAME]}/gcc.rpm"
        cases = (
            (LEAP_NAME, slfo_path, "invalid base.lock owner"),
            (HOME_NAME, slfo_path, "invalid base.lock owner"),
            (BACKPORTS_NAME, slfo_path, "invalid base.lock OBS path"),
            (SLFO_NAME, slfo_path.replace("SUSE:SLFO:1.2", "SUSE:SLFO:1.3"), "invalid base.lock OBS path"),
            (SLFO_NAME, slfo_path.replace("x86_64", "aarch64"), "invalid base.lock OBS path"),
            (SLFO_NAME, slfo_path.replace("/gcc.rpm", "/../gcc.rpm"), "invalid base.lock OBS path"),
            (SLFO_NAME, slfo_path.replace("/gcc.rpm", "/other.rpm"), "invalid base.lock OBS path"),
            (SLFO_NAME, "distribution/leap/16.0/repo/oss/x86_64/gcc.rpm", "invalid base.lock OBS path"),
        )
        for owner, path, error in cases:
            with self.subTest(owner=owner, path=path):
                self.reset_state()
                with (self.root / "base.lock").open("a") as lock:
                    lock.write(f"{owner} gcc {path} {'0' * 64}\n")
                self.seed(error)
                self.assertEqual(self.state.writes, [])
                self.assertEqual(self.state.downloads, [])

    def test_reject_obs_paths_in_source_lock(self):
        (self.root / "sources.lock").write_text(
            f"glibc public{REPOS[SLFO_NAME]}/glibc.rpm {'0' * 64} glibc.spec\n"
        )
        self.seed("invalid locked CDN RPM path")
        self.assertEqual(self.state.downloads, RPM_ROUTES)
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
