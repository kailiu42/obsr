# SPDX-License-Identifier: GPL-2.0-or-later

import hashlib
import json
from pathlib import Path
import platform
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import assemble


class AssemblyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.scratch = Path(directory.name)
        self.install = self.scratch / "install"
        self.root = self.scratch / "out"
        self.install.mkdir()
        self.root.mkdir()
        self.arm = assemble.load_lock(assemble.BUNDLE / "locks/aarch64.json", "aarch64")

    def test_both_committed_locks_contain_native_packages(self):
        for arch in assemble.MACHINES:
            lock = assemble.load_lock(assemble.BUNDLE / "locks" / f"{arch}.json", arch)
            self.assertTrue(any(p["arch"] == arch and p["name"] == "glibc"
                                for p in lock["packages"]))

    def test_wrong_architecture_and_changed_origin_fail_closed(self):
        path = self.scratch / "lock.json"
        path.write_text(json.dumps(self.arm))
        with self.assertRaisesRegex(ValueError, "architecture"):
            assemble.load_lock(path, "x86_64")
        self.arm["packages"][0]["url"] = "https://example.org/untrusted.rpm"
        path.write_text(json.dumps(self.arm))
        with self.assertRaisesRegex(ValueError, "unexpected RPM source"):
            assemble.load_lock(path, "aarch64")

    def test_corrupt_download_is_rejected_before_rpm_tools(self):
        package = {"name": "sample", "sha256": hashlib.sha256(b"expected").hexdigest()}
        (self.scratch / "sample.rpm").write_bytes(b"modified")
        with patch.object(assemble, "CACHE", self.scratch):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                assemble.verify_rpm(package, self.scratch / "unused-keyring")

    def test_missing_tool_and_missing_rpmpopt_rejected(self):
        files = {f"usr/lib/rpm/{name}": {"rpm"}
                 for name in ["rpmrc", "macros", "suse/macros"]}
        for f in files:
            path = self.install / f
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        tools = assemble.ToolRoot(self.install, self.root, files, "aarch64")
        with self.assertRaisesRegex(ValueError, "missing locked runtime file"):
            tools.locate(["usr/bin/rpm"])
        with self.assertRaisesRegex(ValueError, "rpmpopt"):
            tools.configure_rpm()

    def test_library_symlinks_keep_intermediate_links_and_real_file(self):
        directory = self.install / "usr/lib64"
        directory.mkdir(parents=True)
        (self.install / "lib64").symlink_to("/usr/lib64")
        (directory / "libtest.so").symlink_to("libtest.so.0")
        (directory / "libtest.so.0").symlink_to("libtest.so.0.1")
        (directory / "libtest.so.0.1").write_bytes(b"library")
        paths = ("lib64", "usr/lib64/libtest.so", "usr/lib64/libtest.so.0",
                 "usr/lib64/libtest.so.0.1")
        tools = assemble.ToolRoot(self.install, self.root, dict.fromkeys(paths, {"lib"}), "aarch64")
        tools.copy("lib64/libtest.so")
        copied = assemble.overlay.resolve(self.root, "lib64/libtest.so")
        self.assertEqual(copied.read_bytes(), b"library")

    @unittest.skipUnless(platform.machine() in assemble.MACHINES, "needs a supported native ISA")
    def test_elf_rejects_wrong_isa(self):
        wrong = next(arch for arch in assemble.MACHINES if arch != platform.machine())
        with self.assertRaisesRegex(ValueError, "ELF64"):
            assemble.elf(Path("/usr/bin/true"), wrong)
