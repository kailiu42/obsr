import gzip
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from index import check_signatures, release


class UpstreamRelease(unittest.TestCase):
    description = "Description: Debian rebuild and publication (standard)\n"

    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        indexes = {}
        for name in ("Packages", "Sources"):
            data = b"Package: obsr-app\nVersion: 1\n"
            indexes[name] = data
            indexes[name + ".gz"] = gzip.compress(data, mtime=0)
        for name, data in indexes.items():
            (self.directory / name).write_bytes(data)
        self.header = (
            "Archive: standard\n"
            "Codename: standard\n"
            "Origin: obs://build.example.invalid/obsr-e2e:debian/standard\n"
            "Label: obsr-e2e:debian\n"
            "Architectures: amd64\n"
            "Date: Thu, 01 Jan 1970 00:00:00 +0000\n"
        )
        for tag, algorithm in (("MD5Sum", "md5"), ("SHA1", "sha1"), ("SHA256", "sha256")):
            self.header += f"{tag}:\n" + "".join(
                f" {hashlib.new(algorithm, data).hexdigest()} {len(data)} {name}\n"
                for name, data in indexes.items()
            )

    def normalize(self, description):
        (self.directory / "Release").write_text(self.header + description)
        return release(self.directory, "upstream")

    def test_validates_and_removes_upstream_description(self):
        self.assertEqual(
            self.normalize(self.description),
            {"archive": "standard", "codename": "standard", "label": "obsr-e2e:debian"},
        )

    def test_rejects_incorrect_or_missing_description(self):
        for description in (
            "Description: Debian rebuild and publication\n",
            "Description: Debian rebuild and publication (testing)\n",
            "Description: Other project (standard)\n",
            "",
        ):
            with self.subTest(description=description):
                with self.assertRaisesRegex(ValueError, "unexpected upstream Release Description"):
                    self.normalize(description)

    def test_rejects_duplicate_description(self):
        with self.assertRaisesRegex(ValueError, "invalid field 'description:"):
            self.normalize(self.description + self.description[:1].lower() + self.description[1:])


class SignedRelease(unittest.TestCase):
    release = b"Archive: standard\nCodename: standard\n"

    @classmethod
    def setUpClass(cls):
        home = cls.enterClassContext(tempfile.TemporaryDirectory(prefix="obsr-oracle-"))
        cls.gpg = ["gpg", "--batch", "--no-options", "--homedir", home]
        cls.addClassCleanup(
            subprocess.run, ["gpgconf", "--homedir", home, "--kill", "gpg-agent"], check=True
        )
        subprocess.run(
            cls.gpg + [
                "--pinentry-mode", "loopback", "--passphrase", "",
                "--quick-generate-key", "OBSR oracle test <fixture@example.invalid>",
                "ed25519", "sign", "0",
            ],
            check=True,
            capture_output=True,
        )
        cls.public_key = subprocess.check_output(cls.gpg + ["--armor", "--export"])

    def sign(self, directory, cleartext):
        (directory / "project.asc").write_bytes(self.public_key)
        (directory / "Release.key").write_bytes(self.public_key)
        (directory / "Release").write_bytes(self.release)
        subprocess.run(
            self.gpg + ["--armor", "--output", "Release.gpg", "--detach-sign", "Release"],
            cwd=directory,
            check=True,
        )
        subprocess.run(
            self.gpg + ["--armor", "--output", "InRelease", "--clearsign"],
            input=cleartext,
            cwd=directory,
            check=True,
        )

    def test_accepts_exact_release_and_one_framing_lf(self):
        for added_lf in (b"", b"\n"):
            with self.subTest(added_lf=added_lf), tempfile.TemporaryDirectory() as work:
                self.sign(Path(work), self.release + added_lf)
                check_signatures(Path(work))

    def test_rejects_divergent_release_even_with_valid_signatures(self):
        for cleartext in (self.release.replace(b"standard", b"wrong", 1), self.release + b"\n\n"):
            with self.subTest(cleartext=cleartext), tempfile.TemporaryDirectory() as work:
                self.sign(Path(work), cleartext)
                with self.assertRaisesRegex(ValueError, "signed Release views differ"):
                    check_signatures(Path(work))
