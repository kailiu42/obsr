"""Exercise every Alpine oracle CLI operation with signed APK v2 fixtures."""

import base64
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("index.py")
KEY = "obsr-test.rsa.pub"
INDEX = "APKINDEX.tar.gz"


def entry(name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info.tobuf(format=tarfile.USTAR_FORMAT) + data + bytes(-len(data) % 512)


class IndexCliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.signer = cls.root / "signer.pem"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", cls.signer],
            check=True, capture_output=True,
        )
        cls.public_key = subprocess.check_output(
            ["openssl", "pkey", "-in", cls.signer, "-pubout"],
        )

    def sign(self, side, compressed):
        algorithm, prefix = ("sha1", "RSA") if side == "upstream" else ("sha256", "RSA256")
        signed = subprocess.check_output(
            ["openssl", "dgst", f"-{algorithm}", "-sign", self.signer], input=compressed,
        )
        return gzip.compress(entry(f".SIGN.{prefix}.{KEY}", signed), mtime=0) + compressed

    def fixture(self, directory, side, *, title="QA fixture", index_title=None):
        directory.mkdir()
        (directory / KEY).write_bytes(self.public_key)
        records = []
        data = gzip.compress(entry("payload", b"fixture") + bytes(1024), mtime=0)
        for name in ("obsr-app", "obsr-data", "obsr-lib"):
            arch = "noarch" if name == "obsr-data" else "x86_64"
            control = gzip.compress(entry(".PKGINFO", (
                f"pkgname = {name}\npkgver = 1.0-r1\narch = {arch}\n"
                f"pkgdesc = {title}\ndatahash = {hashlib.sha256(data).hexdigest()}\n"
            ).encode()), mtime=0)
            package = self.sign(side, control) + data
            (directory / f"{name}-1.0-r1.apk").write_bytes(package)
            control_id = base64.b64encode(hashlib.sha1(control, usedforsecurity=False).digest()).decode()
            records.append(f"P:{name}\nV:1.0-r1\nA:x86_64\nS:{len(package)}\n"
                           f"C:Q1{control_id}\nT:{index_title or title}\n\n")
        body = entry("DESCRIPTION", b"test repository") + entry("APKINDEX", "".join(records).encode())
        if side == "obsr":
            body += bytes(1024)
        (directory / INDEX).write_bytes(self.sign(side, gzip.compress(body, mtime=0)))

    def cli(self, operation, directory):
        args = [sys.executable, "-B", SCRIPT, operation, directory]
        if operation != "key":
            args.append(directory / "report.txt")
        return subprocess.run(args, capture_output=True, text=True, timeout=15)

    def check_success(self, operation, directory):
        result = self.cli(operation, directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_signed_upstream_and_obsr_indexes_compare(self):
        upstream, obsr = self.root / "upstream", self.root / "obsr"
        self.fixture(upstream, "upstream")
        self.fixture(obsr, "obsr")
        self.assertEqual(self.check_success("key", upstream).strip(), KEY)
        reference = json.loads(self.check_success("upstream", upstream))
        self.assertEqual(reference, json.loads(self.check_success("obsr", obsr)))
        self.assertEqual(reference["description"], "test repository")
        self.assertEqual(reference["records"]["obsr-app"]["T"], "QA fixture")
        self.assertIn("P:obsr-app", (upstream / "report.txt").read_text())

        different = self.root / "different"
        self.fixture(different, "obsr", title="different description field")
        self.assertNotEqual(reference, json.loads(self.check_success("obsr", different)))

    def test_signed_index_disagreeing_with_package_is_rejected(self):
        for side in ("upstream", "obsr"):
            with self.subTest(side=side):
                directory = self.root / f"wrong-{side}"
                self.fixture(directory, side, index_title="wrong field")
                result = self.cli(side, directory)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("index disagrees with package", result.stderr)

    def test_key_rejects_duplicate_member_and_terminator(self):
        signature = entry(f".SIGN.RSA.{KEY}", b"test")
        index = gzip.compress(entry("APKINDEX", b""), mtime=0)
        for name, body, error in (
            ("duplicate", signature * 2, "duplicate tar member"),
            ("terminator", signature + bytes(1024), "unexpected tar terminator"),
        ):
            with self.subTest(name=name):
                directory = self.root / name
                directory.mkdir()
                (directory / INDEX).write_bytes(gzip.compress(body, mtime=0) + index)
                result = self.cli("key", directory)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
