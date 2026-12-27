#!/usr/bin/env python3
"""Check the live publication verifier's independent inputs."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from publication import Trust, call, measured_bytes, rootfs_capture, verify_rootfs


class BitBakeImageManifest(unittest.TestCase):
    def test_rpm_uses_native_arch_and_runtime_package_names(self):
        manifest = (
            "obsr-precise-leaf core2-64 1.0\n"
            "obsr-release-trust all 1.0\n"
            "packagegroup-core-ssh-dropbear noarch 1.0\n"
            "dropbear core2_64 1.0\n"
            "kernel-image-6.6.0 qemux86-64 6.6.0\n"
            "rpm core2_64 1.0\n"
            "dnf core2_64 1.0\n"
            "libz1 core2_64 1.0\n"
            "gpg-pubkey noarch 1.0\n"
            "zlib-dbg core2_64 1.0\n"
            "zlib-src core2_64 1.0\n"
            "zlib src 1.0\n"
        )
        feed = {
            ("core2_64", "obsr-precise-leaf"),
            ("noarch", "obsr-release-trust"),
            ("noarch", "packagegroup-core-ssh-dropbear"),
            ("core2_64", "dropbear"),
            ("qemux86_64", "kernel-image-6.6.0"),
            ("core2_64", "rpm"),
            ("core2_64", "dnf"),
            ("core2_64", "libz1"),
        }
        verify_rootfs(manifest, feed, "rpm")
        wrong_feed = (feed - {("core2_64", "libz1")}) | {
            ("core2_64", "zlib"), ("noarch", "libz1"),
        }
        with self.assertRaisesRegex(ValueError, r"BitBake image: core2_64/libz1"):
            verify_rootfs(manifest, wrong_feed, "rpm")

    def test_ipk_keeps_native_architecture_and_requires_installed_subpackages(self):
        installed = {
            ("core2-64", "obsr-precise-leaf"),
            ("all", "obsr-release-trust"),
            ("all", "packagegroup-core-ssh-dropbear"),
            ("core2-64", "dropbear"),
            ("qemux86-64", "kernel-image-6.6.0"),
            ("core2-64", "opkg"),
            ("core2-64", "gnupg-gpg"),
            ("core2-64", "openssl-dev"),
        }
        manifest = "".join(f"{name} {arch} 1.0-r0\n" for arch, name in sorted(installed))
        verify_rootfs(manifest, installed, "ipk")
        with self.assertRaisesRegex(ValueError, r"BitBake image: core2-64/openssl-dev"):
            verify_rootfs(manifest, installed - {("core2-64", "openssl-dev")}, "ipk")
        substitute = (installed - {("all", "obsr-release-trust")}) | {
            ("noarch", "obsr-release-trust"),
        }
        with self.assertRaisesRegex(ValueError, r"BitBake image: all/obsr-release-trust"):
            verify_rootfs(manifest, substitute, "ipk")

    def test_rejects_a_publication_download_as_the_independent_manifest(self):
        with tempfile.TemporaryDirectory() as temporary:
            scratch = Path(temporary).resolve()
            published = scratch / "published"
            published.mkdir()
            manifest = published / "versioned.rootfs.manifest"
            manifest.write_text("busybox all 1.0-r0\n", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "came from the publication download"):
                rootfs_capture(published, "image/versioned.rootfs.ext4", manifest)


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
