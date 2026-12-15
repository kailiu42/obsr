import importlib.util
import unittest
from pathlib import Path


spec = importlib.util.spec_from_file_location("verify_apt", Path(__file__).with_name("verify-apt.py"))
apt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(apt)


class Rejections(unittest.TestCase):
    def test_corrupt_package_requires_apt_hash_rejection(self):
        message = (
            "Err:1 http://mirror ./ obsr-app 1.0\n"
            "  Hash Sum mismatch\n"
            "E: Failed to fetch http://mirror/amd64/obsr-app_1.0_amd64.deb  Hash Sum mismatch\n"
        )
        self.assertEqual(apt.apt_rejection(100, message, apt.BAD_HASH), "Hash Sum mismatch")
        self.assertIsNone(apt.apt_rejection(0, message, apt.BAD_HASH))
        self.assertIsNone(apt.apt_rejection(100, "Get:1 http://mirror/Hash Sum mismatch\n", apt.BAD_HASH))
        self.assertIsNone(apt.apt_rejection(100, message + "E: Connection failed\n", apt.BAD_HASH))

    def test_wrong_signer_requires_key_diagnostic_not_missing_or_offline(self):
        bad = (
            "W: GPG error: http://mirror ./ InRelease: The following signatures couldn't be verified "
            "because the public key is not available: NO_PUBKEY ABCD1234\n"
            "E: The repository 'http://mirror ./ InRelease' is not signed.\n"
        )
        self.assertEqual(apt.apt_rejection(100, bad, "NO_PUBKEY"), "NO_PUBKEY")
        for reason in ("404  Not Found", "Certificate verification failed", "Temporary failure resolving mirror"):
            with self.subTest(reason=reason):
                self.assertIsNone(apt.apt_rejection(100, f"E: Failed to fetch InRelease {reason}\n", "NO_PUBKEY"))


class RestrictedRepository(unittest.TestCase):
    def test_restricted_release_rejects_nonempty_source_index(self):
        self.assertEqual(apt.phase_sources(b"", 2, "restricted"), {})
        with self.assertRaisesRegex(apt.Failure, "still publishes source entries"):
            apt.phase_sources(b"Package: obsr-lib\nDirectory: src\n", 2, "restricted")

    def test_old_urls_include_source_descriptor_members_and_debug_not_regular_debs(self):
        old = {
            "obsr-lib": ("2.0", "obsr-lib_2.0.dsc", {
                "obsr-lib_2.0.dsc": ("", 0),
                "obsr-lib_2.0.tar.xz": ("", 0),
            }),
        }
        build = {
            "obsr-lib-dbgsym_2.0_amd64.ddeb": "",
            "obsr-lib_2.0_amd64.deb": "",
            "obsr-lib_2.0_amd64.changes": "",
        }
        debug = apt.debug_paths(build)
        statuses = {
            "src/obsr-lib_2.0.dsc": 403,
            "src/obsr-lib_2.0.tar.xz": 404,
            "amd64/obsr-lib-dbgsym_2.0_amd64.ddeb": 404,
            "amd64/obsr-lib_2.0_amd64.deb": 200,
            "amd64/obsr-lib_2.0_amd64.changes": 200,
        }
        for path, expected in statuses.items():
            if expected == 200:
                continue
            for status in (200, 502):
                mapping = statuses | {path: status}
                with self.subTest(path=path, status=status), self.assertRaisesRegex(apt.Failure, path):
                    apt.check_old_urls(lambda p: (mapping[p], b""), old, debug)
        self.assertEqual(apt.check_old_urls(lambda p: (statuses[p], b""), old, debug), 3)
