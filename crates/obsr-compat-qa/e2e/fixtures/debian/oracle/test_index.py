import subprocess
import tempfile
import unittest
from pathlib import Path

from index import check_signatures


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
