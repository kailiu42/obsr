#!/usr/bin/env python3
"""Narrow check of the live verifier with an ephemeral OpenPGP signing key."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from publication import Trust, call, measured_bytes


class PublicationSignature(unittest.TestCase):
    def test_verified_signature_does_not_accept_altered_checksums(self):
        with tempfile.TemporaryDirectory(prefix="obsr-publication-test-") as temporary:
            scratch = Path(temporary)
            signer = scratch / "signer"
            signer.mkdir(mode=0o700)
            gpg = ("gpg", "--no-options", "--homedir", str(signer), "--batch")
            userid = "OBSR publication regression <publication@example.invalid>"
            call(*gpg, "--pinentry-mode", "loopback", "--passphrase", "",
                 "--quick-generate-key", userid, "ed25519", "sign", "1d")
            fields = call(*gpg, "--with-colons", "--list-keys", userid).splitlines()
            fingerprint = next(row.split(":")[9] for row in fields if row.startswith("fpr:"))
            key = scratch / "key.asc"
            key.write_text(call(*gpg, "--armor", "--export", fingerprint), encoding="ascii")
            checksums = scratch / "sha256sums"
            signature = scratch / "sha256sums.asc"
            original = b"a" * 64 + b"  build-manifest.json\n"
            checksums.write_bytes(original)
            call(*gpg, "--armor", "--local-user", fingerprint, "--output", str(signature),
                 "--detach-sign", str(checksums))
            trust = Trust(scratch, key, fingerprint)
            signature_file = measured_bytes(signature.read_bytes())
            proof = trust.detached(checksums, signature, measured_bytes(original), signature_file)
            self.assertEqual(proof["primary_fingerprint"], fingerprint)
            altered = b"b" + original[1:]
            checksums.write_bytes(altered)
            with self.assertRaises(subprocess.CalledProcessError):
                trust.detached(checksums, signature, measured_bytes(altered), signature_file)


if __name__ == "__main__":
    unittest.main()
