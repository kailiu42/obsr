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
from urllib.parse import parse_qs, unquote, urlsplit
from xml.etree import ElementTree as ET


SEED = Path(__file__).resolve().parents[3] / "staging" / "seed"
BASE = "/source/openSUSE:Leap:16.0"
HOME = "/source/home:admin"
REPO = "/build/openSUSE:Leap:16.0/standard/x86_64/_repository"
PACKAGES = ("glibc", "kernel", "zlib", "gawk", "hello")
TOKEN_ENDPOINT = "/protocol/openid-connect/token"
STAGING_ISSUER = "http://keycloak-obsr-staging.obsr-staging.svc:8080/realms/obsr-staging"
CLIENT_SECRET = "fixture-client-secret+a&b=c"
TOKEN_PREFIX = "fixture.oidc.access-token"
RPM_NAMES = ("gcc", "libgcc", "libgcc-compat")
RPM_FILENAMES = {name: f"{name}-1.2-3.x86_64.rpm" for name in RPM_NAMES}
RPM_FILENAMES["libgcc"] = "libgcc-1.2~rc1-3.x86_64.rpm"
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
        self.has_key = False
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
        def lock_row(name, path, data, spec=""):
            self.upstream["/cdn/" + path] = data
            return " ".join(filter(None, (name, path, hashlib.sha256(data).hexdigest(), spec)))

        base_rows = [
            lock_row(name, f"x86_64/{filename}", rpm({"binary": name.encode()}))
            for name, filename in RPM_FILENAMES.items()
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
        for name in ("seed.sh", "base.xml", "home.xml"):
            shutil.copyfile(SEED / name, root / name)
        (root / "prjconf").write_text("Type: spec\n")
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
        if route == TOKEN_ENDPOINT or route.startswith("/cdn/"):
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
        if code := self.fail.pop((method, route), None):
            # Error response bodies must not be echoed, even if they contain credentials.
            return code, f"{CLIENT_SECRET} {TOKEN_PREFIX}".encode()

        if route == TOKEN_ENDPOINT:
            self.tokens += 1
            token = "invalid\nheader" if self.invalid_token else f"{TOKEN_PREFIX}.{self.tokens}"
            return 200, json.dumps({"token_type": "Bearer", "access_token": token, "expires_in": 300}).encode()
        if route.startswith("/cdn/"):
            assert method == "GET"
            self.downloads.append(route)
            self.last_download_token = self.tokens
            return 200, self.upstream[route]
        if method == "GET":
            return self.read(route, query)
        self.writes.append((method, route))
        return self.write(method, route, query, body)

    def read(self, route, query):
        if route.endswith("/_meta"):
            return (200, self.objects[route]) if route in self.objects else (404, b"")
        if route.endswith("/_history"):
            assert query == {"limit": ["1"]}, query
            target = route.removesuffix("/_history")
            if target == BASE + "/_project":
                assert BASE + "/_meta" in self.objects
                configured = self.config is not None
            else:
                assert target + "/_meta" in self.objects
                configured = target.rsplit("/", 1)[1] in self.committed
            rev = '<revision rev="1"><comment>present</comment></revision>' if configured else ""
            return 200, f"<revisionlist>\n{rev}\n</revisionlist>".encode()
        if route == REPO:
            root = ET.Element("binarylist")
            for name in self.repo:
                ET.SubElement(root, "binary", {"filename": name, "size": "1", "mtime": "42"})
            return 200, ET.tostring(root)
        if route == HOME + "/_pubkey":
            assert HOME + "/_meta" in self.objects
            return (200, b"public key") if self.has_key else (404, b"")
        raise AssertionError(f"unexpected GET {route}")

    def write(self, method, route, query, body):
        if method == "PUT" and route.endswith("/_meta"):
            assert route not in self.objects, f"overwriting {route}"
            tree = ET.fromstring(body)
            if tree.tag == "project":
                assert route in (BASE + "/_meta", HOME + "/_meta") and tree.get("name") == route.split("/")[2]
                assert tree.find("./person[@userid='admin'][@role='maintainer']") is not None
                assert tree.findtext("./repository[@name='standard']/arch") == "x86_64"
                if route.startswith(BASE):
                    for flag in ("build", "publish"):
                        assert tree.find(f"./{flag}/disable") is not None
                else:
                    path = tree.find("./repository/path")
                    assert path.attrib == {"project": BASE.split("/")[2], "repository": "standard"}
            else:
                assert self.has_key, "package created before signing key"
                assert tree.tag == "package" and tree.attrib == {
                    "name": route.split("/")[3], "project": "home:admin"
                }
            self.objects[route] = body
            return 201, b'<status code="ok"/>'
        if method == "PUT" and route == BASE + "/_config":
            assert BASE + "/_meta" in self.objects and self.config is None
            self.config = body
            return 204, b""
        if method == "PUT" and route == REPO + "/base.cpio":
            assert not query, "batch must not wipe existing RPMs"
            assert self.tokens > self.last_download_token, "stale token after RPM downloads"
            files = read_cpio(body)
            for filename, contents in files.items():
                assert filename not in self.repo, "overwriting repository RPM"
                assert contents == self.upstream["/cdn/x86_64/" + filename]
            self.repo.update(files)
            return 200, b'<status code="ok"/>'
        if method == "POST" and route == HOME:
            assert query == {"cmd": ["createkey"]} and not self.has_key
            assert HOME + "/_meta" in self.objects
            self.has_key = True
            return 200, b'<status code="ok"/>'
        if route.startswith(HOME + "/"):
            package, _, name = route.removeprefix(HOME + "/").partition("/")
            assert self.has_key and f"{HOME}/{package}/_meta" in self.objects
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

    def do_GET(self):
        state = self.server.state
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            status, data = state.reply(self.command, self.path, self.headers, body)
        except (AssertionError, KeyError, ValueError, ET.ParseError) as error:
            state.errors.append(f"{self.command} {self.path}: {error}")
            status, data = 500, b"fixture assertion failed"
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/redirect-must-not-be-followed")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_PUT = do_POST = do_GET


class SeedConfigContract(unittest.TestCase):
    def test_bootstrap_dependencies_are_locked_in_the_correct_stage(self):
        directives, _, _ = (SEED / "prjconf").read_text().partition("\nMacros:\n")
        locked = {line.split()[0] for line in (SEED / "base.lock").read_text().splitlines()
                  if line.strip() and not line.lstrip().startswith("#")}
        stages = {
            "preinstall": {"rpm", "glibc", "libgcrypt20", "libjitterentropy3", "bash", "bash-sh"},
            "vminstall": {"util-linux", "perl-base", "kernel-obs-build"},
        }
        for stage in (*stages, "required", "support"):
            with self.subTest(stage=stage):
                packages = set()
                for line in directives.splitlines():
                    key, _, value = line.partition("#")[0].partition(":")
                    if key.strip().lower() == stage:
                        packages.update(value.split())
                self.assertEqual(stages.get(stage, set()) - packages, set(), f"missing from {stage}")
                self.assertEqual(packages - locked, set(), f"unlocked packages in {stage}")

    def test_install_info_prereq_has_a_locked_shell_provider_in_both_phases(self):
        directives, start, rest = (SEED / "prjconf").read_text().partition("\nMacros:\n")
        macros, end, _ = rest.partition("\n:Macros")
        self.assertTrue(start and end, "missing Macros block")
        for text, prefix in ((directives, "%define install_info_prereq"),
                             (macros, "%install_info_prereq")):
            with self.subTest(definition=prefix):
                key = prefix.split()
                definitions = []
                for line in text.splitlines():
                    words = line.partition("#")[0].split()
                    if words[:len(key)] == key:
                        definitions.append(words[len(key):])
                self.assertEqual(definitions, [["/bin/sh"]])

        shell_providers = set()
        preferences = set()
        for line in directives.splitlines():
            key, _, value = line.partition("#")[0].partition(":")
            words = value.split()
            if key.strip().lower() == "fileprovides" and words[:1] == ["/bin/sh"]:
                shell_providers.update(words[1:])
            elif key.strip().lower() == "prefer":
                preferences.update(words)
        self.assertIn("bash-sh", shell_providers)
        self.assertIn("bash-sh", preferences)
        self.assertNotIn("-bash-sh", preferences)


class SeedContract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="obsr-seed-contract-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.state = State()
        self.state.fixtures(self.root)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.state = self.state
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def seed(self, expected=None, *, issuer="fixture", expected_token_url=None):
        url = f"http://127.0.0.1:{self.server.server_port}"
        root = Path("/fixture") if IMAGE else self.root
        env = {
            "HOME": str(root),
            "CURL_HOME": str(root),
            "TMPDIR": str(root),
            "NO_PROXY": "127.0.0.1",
            "no_proxy": "127.0.0.1",
            "OBSR_SEED_API": url,
            "OBSR_SEED_UPSTREAM": f"{url}/cdn",
            "OBSR_SEED_SECRET_FILE": str(root / "client-secret"),
            "OBSR_SEED_DATA_DIR": str(root),
        }
        if issuer is not None:
            env["OBSR_SEED_ISSUER"] = url if issuer == "fixture" else issuer
        if expected_token_url is not None:
            # Check the complete URL before forwarding the request body to the
            # fixture. All other requests must stay on the loopback API/CDN.
            (self.root / "curl-fixture.sh").write_text("""\
curl() {
    local target=${!#}
    case "$target" in
        "$EXPECTED_TOKEN_URL")
            command curl "${@:1:$#-1}" "$FIXTURE_TOKEN_URL" ;;
        "$OBSR_SEED_API"/source/* | "$OBSR_SEED_API"/build/* | "$OBSR_SEED_UPSTREAM"/*)
            command curl "$@" ;;
        *)
            printf 'unexpected seed request URL: %s\\n' "$target" >&2
            return 1 ;;
    esac
}
""", encoding="utf-8")
            env.update({
                "BASH_ENV": str(root / "curl-fixture.sh"),
                "EXPECTED_TOKEN_URL": expected_token_url,
                "FIXTURE_TOKEN_URL": url + TOKEN_ENDPOINT,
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
            command += [IMAGE, *args]
        else:
            command = ["bash", *args]
        host_env = os.environ.copy()
        host_env.pop("OBSR_SEED_ISSUER", None)
        host_env.pop("BASH_ENV", None)
        run = subprocess.run(command, env=host_env | env if not IMAGE else host_env,
                             capture_output=True, text=True, timeout=25, check=False)
        output = run.stdout + run.stderr
        for credential in (CLIENT_SECRET, TOKEN_PREFIX):
            self.assertNotIn(credential, output)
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

    def test_create_sign_stage_commit_then_rerun_without_writes(self):
        output = self.seed()
        self.assertIn("seed: imported 3 base RPM(s)", output)
        self.assertIn("seed: imported sources for home:admin/kernel", output)
        self.assertNotIn("no changes", output)
        self.assertEqual(self.state.writes[:5], [
            ("PUT", BASE + "/_meta"),
            ("PUT", BASE + "/_config"),
            ("PUT", REPO + "/base.cpio"),
            ("PUT", HOME + "/_meta"),
            ("POST", HOME),
        ])
        self.assertEqual(set(self.state.repo), set(RPM_FILENAMES.values()))
        self.assertEqual(self.state.committed, self.state.expected_sources)
        self.assertEqual([route for method, route in self.state.writes[5:] if method == "POST"],
                         [f"{HOME}/{pkg}" for pkg in PACKAGES])
        self.assertGreater(self.state.tokens, 1, "token is only obtained once")
        self.state.writes.clear()
        self.state.downloads.clear()
        output = self.seed()
        self.assertEqual(self.state.writes, [])
        self.assertEqual(self.state.downloads, [])
        self.assertIn("seed: no changes; all seed data already present", output)

    def test_keep_edits_and_other_versions_while_only_filling_gaps(self):
        self.state.objects.update({p + "/_meta": b"custom project" for p in (BASE, HOME)})
        self.state.objects.update({f"{HOME}/{pkg}/_meta": b"custom package" for pkg in PACKAGES[:-1]})
        self.state.config = b""  # This is a config revision, not a never-created config.
        self.state.repo = {"gcc-99-1.noarch.rpm": b"another version", "libgcc-compat.rpm": b"built alias"}
        self.state.committed = {pkg: {"custom.spec": b"source edits"} for pkg in PACKAGES[:-1]}
        orig_objects = self.state.objects.copy()
        orig_sources = self.state.committed.copy()
        self.state.has_key = True
        self.seed()
        self.assertEqual(self.state.config, b"")
        for path, body in orig_objects.items():
            self.assertEqual(self.state.objects[path], body)
        for pkg, files in orig_sources.items():
            self.assertEqual(self.state.committed[pkg], files)
        self.assertEqual(self.state.downloads, [
            "/cdn/x86_64/" + RPM_FILENAMES["libgcc"], "/cdn/src/hello.src.rpm",
        ])
        self.assertEqual(self.state.repo["gcc-99-1.noarch.rpm"], b"another version")
        self.assertEqual(self.state.writes, [
            ("PUT", REPO + "/base.cpio"),
            ("PUT", HOME + "/hello/_meta"),
            ("PUT", HOME + "/hello/hello.spec"),
            ("PUT", HOME + "/hello/patch & fix+.patch"),
            ("POST", HOME + "/hello"),
        ])

    def test_resume_after_config_and_source_upload_interruptions(self):
        self.state.fail["PUT", BASE + "/_config"] = 503
        self.seed("HTTP 503")
        self.assertEqual(self.state.writes, [("PUT", BASE + "/_meta")])
        self.assertIsNone(self.state.config)

        self.state.fail["PUT", HOME + "/glibc/patch & fix+.patch"] = 503
        self.state.writes.clear()
        self.seed("HTTP 503")
        self.assertNotIn(("PUT", BASE + "/_meta"), self.state.writes)
        self.assertEqual(self.state.config, b"Type: spec\n")
        self.assertEqual(set(self.state.staged["glibc"]), {"glibc.spec"})
        self.assertEqual(self.state.committed, {})

        self.state.writes.clear()
        self.seed()
        self.assertNotIn(("PUT", HOME + "/glibc/_meta"), self.state.writes)
        self.assertNotIn(("PUT", REPO + "/base.cpio"), self.state.writes)
        self.assertEqual(self.state.committed, self.state.expected_sources)

    def test_successful_http_commit_negotiation_without_revision_is_failure(self):
        self.state.missing_blobs = True
        self.seed("commitfilelist did not commit glibc")
        self.assertEqual(self.state.committed, {})

    def test_reject_non_success_statuses_and_redirects(self):
        first_rpm = "/cdn/x86_64/" + RPM_FILENAMES["gcc"]
        cases = (
            ("POST", TOKEN_ENDPOINT, 302),
            ("GET", BASE + "/_meta", 302),
            ("GET", BASE + "/_meta", 403),
            ("GET", BASE + "/_meta", 500),
            ("PUT", BASE + "/_meta", 404),
            ("GET", first_rpm, 302),
            ("GET", first_rpm, 404),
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
        self.state.upstream["/cdn/x86_64/" + RPM_FILENAMES["gcc"]] = b"wrong bytes"
        self.seed("sha256 mismatch")
        self.assertNotIn(("PUT", REPO + "/base.cpio"), self.state.writes)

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
