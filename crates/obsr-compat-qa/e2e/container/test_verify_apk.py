"""APK verifier parser tests; set OBSR_QA_ALPINE_IMAGE for a native TLS smoke."""

import base64
from functools import partial
import gzip
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import module_from_spec, spec_from_file_location
import io
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tarfile
import tempfile
from threading import Thread
import unittest


HERE = Path(__file__).resolve().parent
SPEC = spec_from_file_location("verify_apk", HERE / "verify-apk.py")
apk = module_from_spec(SPEC)
SPEC.loader.exec_module(apk)
KEY = "obsr-e2e:test@localhost-00000001.rsa.pub"
IMAGE = os.environ.get("OBSR_QA_ALPINE_IMAGE")


def command(*args, payload=None):
    result = subprocess.run(args, input=payload, capture_output=True, timeout=60)
    if result.returncode:
        raise AssertionError(
            f"{args[0]} returned {result.returncode}:\n"
            + (result.stdout + result.stderr).decode(errors="replace"),
        )
    return result.stdout


def package_control(payload, *, name="obsr-data", version="2.0-r1", size=4, datahash=True):
    arch = "noarch" if name == "obsr-data" else "x86_64"
    contents = (
        f"pkgname = {name}\npkgver = {version}\narch = {arch}\n"
        f"size = {size}\npkgdesc = APK verifier fixture\nlicense = MIT\n"
    )
    if name == "obsr-app":
        contents += "depend = obsr-lib\ndepend = obsr-data\n"
    if datahash:
        contents += f"datahash = {hashlib.sha256(payload).hexdigest()}\n"
    return apk.archive_file(".PKGINFO", contents.encode(), continuation=True)


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.signature = apk.archive_file(apk.SIGNATURE + KEY, b"shape only", continuation=True)
        self.data = apk.archive_file(apk.MARKER, b"2.0\n")
        self.control = package_control(self.data)

    def test_requires_one_expected_rsa256_tar_entry(self):
        impostors = [
            apk.archive_file(".SIGN.RSA." + KEY, b"legacy", continuation=True),
            apk.archive_file(apk.SIGNATURE + "other.rsa.pub", b"wrong name", continuation=True),
            gzip.compress(gzip.decompress(self.signature) * 2),
        ]
        for signature in impostors:
            with self.subTest(signature=signature[:16]):
                with self.assertRaisesRegex(apk.Invalid, "expected one RSA256"):
                    apk.package(signature + self.control + self.data, KEY)

    def test_requires_exact_v2_member_boundaries(self):
        with self.assertRaisesRegex(apk.Invalid, "not APK v2"):
            apk.package(b"ADB." + bytes(512), KEY)
        with self.assertRaisesRegex(apk.Invalid, "exactly 3 APK v2 gzip members"):
            apk.package(self.signature + self.control + self.data * 2, KEY)
        with self.assertRaisesRegex(apk.Invalid, "expected 3 APK v2 gzip members"):
            apk.package(self.control + self.data, KEY)

    def test_requires_datahash_of_exact_compressed_bytes(self):
        with self.assertRaisesRegex(apk.Invalid, "missing .PKGINFO datahash"):
            apk.package(self.signature + package_control(self.data, datahash=False) + self.data, KEY)
        # Comparing extracted file contents would miss this changed gzip header.
        with self.assertRaisesRegex(apk.Invalid, "datahash does not match"):
            apk.package(self.signature + self.control + apk.flipped(self.data, 4), KEY)

    def test_rejects_duplicate_index_metadata(self):
        index = apk.archive_file("APKINDEX", b"P:obsr-data\nV:2.0-r1\nV:3.0-r1\n", continuation=True)
        with self.assertRaisesRegex(apk.Invalid, "bad index line"):
            apk.index_records(self.signature + index, KEY)

    def test_index_requires_eof_at_tar_entry_boundary(self):
        index = apk.archive_file("APKINDEX", b"P:obsr-data\nV:2.0-r1\n", continuation=True)
        self.assertEqual(apk.index_records(self.signature + index, KEY)["obsr-data"]["V"], "2.0-r1")
        body = gzip.decompress(index)
        for invalid, diagnostic in (
            (body[:-1], "truncated APK v2 tar member"),
            (body + bytes(512), "unexpected tar terminator"),
            (body + bytes(1024), "unexpected tar terminator"),
        ):
            with self.subTest(size=len(invalid)):
                with self.assertRaisesRegex(apk.Invalid, diagnostic):
                    apk.index_records(self.signature + gzip.compress(invalid), KEY)

    def test_invalid_control_version_cannot_use_the_expected_filename(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp) / "withdrawn"
            write_generation(
                directory, "invalid-version",
                {"obsr-lib": ("usr/lib/libobsr.so.1", b"library"), "obsr-data": (apk.MARKER, b"2.0\n")},
                lambda _: self.signature,
            )
            for file in directory.glob("*.apk"):
                file.rename(file.with_name(file.name.replace("invalid-version", "2.0-r1")))
            manifest = directory / "expected.tsv"
            manifest.write_text(manifest.read_text().replace("invalid-version", "2.0-r1"))
            with self.assertRaisesRegex(apk.Invalid, "unexpected identity in .PKGINFO"):
                apk.validate_snapshot(directory, "withdrawn", KEY)


APP = r"""
extern char generation(void);

__attribute__((noreturn, force_align_arg_pointer))
void _start(void) {
    char output[] = "built=X.0 runtime=X.0\n";
    output[6] = '0' + GEN;
    output[18] = generation();
    __asm__ volatile ("syscall" : : "a"(1L), "D"(1L), "S"(output),
                      "d"(sizeof(output)-1) : "rcx", "r11", "memory");
    __asm__ volatile ("syscall" : : "a"(60L), "D"(0L) : "rcx", "r11", "memory");
    __builtin_unreachable();
}
"""


def native_payloads(tmp, generation):
    lib = tmp / "libobsr.so.1"
    exe = tmp / "obsr-app"
    command(
        "cc", "-x", "c", "-", "-fPIC", "-shared", "-nostdlib",
        "-Wl,-soname,libobsr.so.1", "-o", lib,
        payload=f"char generation(void) {{ return '{generation}'; }}".encode(),
    )
    command(
        "cc", "-x", "c", "-", "-DGEN=" + generation, "-fPIC", "-pie", "-nostdlib",
        "-Wl,--dynamic-linker,/lib/ld-musl-x86_64.so.1", "-Wl,-e,_start",
        "-L" + str(tmp), "-l:libobsr.so.1", "-o", exe, payload=APP.encode(),
    )
    return {
        "obsr-app": ("usr/bin/obsr-app", exe.read_bytes()),
        "obsr-lib": ("usr/lib/libobsr.so.1", lib.read_bytes()),
        "obsr-data": (apk.MARKER, f"{generation}.0\n".encode()),
    }


def data_member(path, content):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        parents = list(Path(path).parents)[:-1]
        for parent in reversed(parents):
            directory = tarfile.TarInfo(str(parent))
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            tar.addfile(directory)
        file = tarfile.TarInfo(path)
        file.mode = 0o755 if path == "usr/bin/obsr-app" else 0o644
        file.size = len(content)
        checksum = hashlib.sha1(content, usedforsecurity=False).hexdigest()
        file.pax_headers = {"APK-TOOLS.checksum.SHA1": checksum}
        tar.addfile(file, io.BytesIO(content))
    return gzip.compress(buffer.getvalue(), mtime=0)


def write_generation(path, version, payloads, sign):
    path.mkdir()
    manifest = []
    records = []
    for name, (data_path, content) in sorted(payloads.items()):
        data = data_member(data_path, content)
        control = package_control(data, name=name, version=version, size=len(content))
        blob = sign(control) + control + data
        filename = f"{name}-{version}.apk"
        (path / filename).write_bytes(blob)
        manifest.append(f"{hashlib.sha256(blob).hexdigest()}\t{filename}\n")
        control_id = hashlib.sha1(control, usedforsecurity=False).digest()
        records.append(
            "C:Q1" + base64.b64encode(control_id).decode()
            + f"\nP:{name}\nV:{version}\nA:x86_64\nS:{len(blob)}\n"
            + f"I:{len(content)}\nT:APK verifier fixture\nL:MIT\n"
            + ("D:obsr-lib obsr-data\n" if name == "obsr-app" else "") + "\n",
        )
    body = apk.archive_file("APKINDEX", "".join(records).encode(), continuation=True)
    (path / apk.INDEX).write_bytes(sign(body) + body)
    (path / "expected.tsv").write_text("".join(manifest))


class FixtureHTTP(SimpleHTTPRequestHandler):
    def do_GET(self):
        # The published fixture generation changes without waiting for mtime
        # resolution. Always transfer the then-current signed repository bytes.
        del self.headers["If-Modified-Since"]
        super().do_GET()

    def log_message(self, *_):
        pass


@unittest.skipUnless(IMAGE, "set OBSR_QA_ALPINE_IMAGE to run the native client")
class NativeTest(unittest.TestCase):
    def test_installs_and_upgrades_over_https_without_extra_alpine_tools(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            work, public = tmp / "work", tmp / "public"
            work.mkdir()
            public.mkdir()
            signer, tls_key = tmp / "apk-key.pem", tmp / "tls-key.pem"
            command("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", signer)
            (work / "project-key.pem").write_bytes(command("openssl", "pkey", "-in", signer, "-pubout"))
            command(
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", tls_key, "-out", work / "ca.crt",
            )

            def sign(body):
                signature = command("openssl", "dgst", "-sha256", "-sign", signer, payload=body)
                return apk.archive_file(apk.SIGNATURE + KEY, signature, continuation=True)

            v1, v2 = native_payloads(tmp, "1"), native_payloads(tmp, "2")
            write_generation(work / "v1", "1.0-r1", v1, sign)
            write_generation(work / "v2", "2.0-r1", v2, sign)
            write_generation(
                work / "withdrawn", "2.0-r1",
                {name: file for name, file in v2.items() if name != "obsr-app"}, sign,
            )

            with ThreadingHTTPServer(("127.0.0.1", 0), partial(FixtureHTTP, directory=public)) as server:
                tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                tls.load_cert_chain(work / "ca.crt", tls_key)
                server.socket = tls.wrap_socket(server.socket, server_side=True)
                runner = Thread(target=server.serve_forever, daemon=True)
                runner.start()
                try:
                    for phase in ("v1", "v2", "withdrawn"):
                        self.check_phase(server, work, public, phase)
                finally:
                    server.shutdown()
                    runner.join()

    def check_phase(self, server, work, public, phase):
        arch = public / "x86_64"
        if arch.exists():
            shutil.rmtree(arch)
        shutil.copytree(work / phase, arch, ignore=shutil.ignore_patterns("expected.tsv"))
        command("python3", "-B", HERE / "verify-apk.py", work, phase, KEY)
        container = f"obsr-apk-{work.parent.name}-{phase}"
        try:
            output = command(
                "docker", "run", "--rm", "--name", container, "--pull=never", "--network", "host",
                "--mount", f"type=bind,src={work},dst=/work",
                "--mount", f"type=bind,src={HERE / 'verify-apk.sh'},dst=/verify.sh,readonly",
                IMAGE, "sh", "-c",
                "trap 'chmod -R a+rwX /work' EXIT; sh /verify.sh \"$@\"",
                "verify-apk", phase, f"https://127.0.0.1:{server.server_port}", KEY,
            )
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=10)
            raise
        print(output.decode().strip(), flush=True)


if __name__ == "__main__":
    unittest.main()
