# SPDX-License-Identifier: GPL-2.0-or-later

import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import overlay


class OverlayTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.make_root("tools")
        self.profile = self.base / "profile"
        self.profile_fields = {
            "id": "native",
            "architecture": "x86_64",
            "bootstrap_id": "rpm",
            "bootstrap_sha256": "05" * 32,
        }
        self.profile.write_bytes(json.dumps(self.profile_fields).encode("ascii") + b"\n")
        for name in ("runner", "modprobe", "mkfs.ext4"):
            (self.base / name).write_bytes(name.encode("ascii"))

    def make_root(self, label, reverse=False):
        root = self.base / label
        tools = root / "usr/bin"
        tools.mkdir(parents=True)
        names = ["rpm", "rpmdb", "chroot"]
        for name in reversed(names) if reverse else names:
            path = tools / name
            path.write_bytes(name.encode("ascii"))
            path.chmod(0o755)
        return root

    def package(self, root=None, stdout=subprocess.PIPE):
        return subprocess.run(
            [
                sys.executable, Path(overlay.__file__).resolve(), root or self.root,
                self.base / "runner", self.profile, self.base / "modprobe",
                self.base / "mkfs.ext4",
            ],
            stdout=stdout,
            stderr=subprocess.PIPE,
            timeout=5,
        )

    def assert_rejected(self, message, root=None, stdout=subprocess.PIPE):
        result = self.package(root, stdout)
        error = result.stderr.decode("utf-8")
        self.assertNotEqual(result.returncode, 0, error)
        self.assertIn(message, error)

    def packed(self, root=None):
        result = self.package(root)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        return result.stdout

    def read_archive(self, data):
        stream = io.BytesIO(data)
        entries = {}

        def check_padding():
            size = (-stream.tell()) % 4
            self.assertEqual(stream.read(size), bytes(size))

        while True:
            self.assertEqual(stream.read(6), b"070701")
            fields = tuple(int(stream.read(8), 16) for _ in range(13))
            name_length = fields[11]
            name = stream.read(name_length)
            self.assertEqual(len(name), name_length)
            self.assertEqual(name[-1:], b"\0")
            name = name[:-1].decode("utf-8")
            check_padding()
            payload = stream.read(fields[6])
            self.assertEqual(len(payload), fields[6])
            check_padding()
            if name == "TRAILER!!!":
                self.assertEqual(payload, b"")
                self.assertEqual(stream.tell(), len(data), "unexpected second archive or trailing data")
                return entries
            self.assertNotIn(name, entries)
            entries[name] = (fields, payload)

    def test_archive_contract(self):
        (self.root / "dev").mkdir()  # Existing mount points must not be emitted twice.
        config = self.root / "etc"
        config.mkdir()
        (config / "rpmrc").write_bytes(b"rpm configuration")
        entries = self.read_archive(self.packed())
        for name in (".", "obsr", "dev", "sys", "proc", "buildroot"):
            self.assertTrue(stat.S_ISDIR(entries[name][0][1]), name)
        for name, (fields, _) in entries.items():
            self.assertEqual(fields[2:6], (0, 0, 1, 0), name)  # uid, gid, nlink, mtime
        console, _ = entries["dev/console"]
        self.assertEqual(console[1], stat.S_IFCHR | 0o600)
        self.assertEqual(console[9:11], (5, 1))
        for name in ("runner", "modprobe", "mkfs.ext4"):
            fields, payload = entries[f"obsr/{name}"]
            self.assertEqual(fields[1], stat.S_IFREG | 0o755)
            self.assertEqual(payload, name.encode("ascii"))
        self.assertEqual(entries["obsr/profile"][1], self.profile.read_bytes())
        fields, protocol = entries["obsr/protocol"]
        self.assertEqual(fields[1], stat.S_IFREG | 0o644)
        self.assertEqual(
            json.loads(protocol),
            {"version": 1, "transport": "af-vsock-3lane-v1", "major": 1, "minor_min": 0, "minor_max": 0},
        )
        self.assertEqual(entries["etc/rpmrc"][1], b"rpm configuration")

    def test_bad_profile(self):
        cases = [
            b'{"id":',
            b"[]",
            self.profile.read_bytes().replace(b'"id":', b'"id": "duplicate", "id":'),
            json.dumps(self.profile_fields).encode("utf-16"),
        ]
        for changes in (
            {"architecture": "ppc64le"}, {"bootstrap_id": "has space"}, {"bootstrap_sha256": "z" * 64},
            {"id": 1}, {"unexpected": "field"},
        ):
            cases.append(json.dumps({**self.profile_fields, **changes}).encode("utf-8"))
        for data in cases:
            with self.subTest(data=data):
                self.profile.write_bytes(data)
                self.assert_rejected("invalid runner profile")

    def test_profile_byte_limit(self):
        valid = self.profile.read_bytes().ljust(4096, b" ")
        self.profile.write_bytes(valid)
        self.assertEqual(self.read_archive(self.packed())["obsr/profile"][1], valid)
        self.profile.write_bytes(valid + b" ")
        self.assert_rejected("runner profile exceeds 4096 bytes")

    def test_archive_byte_limit_counts_headers(self):
        with (self.root / "large").open("wb") as file:
            file.truncate(256 * 1024 * 1024)
        self.assert_rejected("runner overlay exceeds 256 MiB", stdout=subprocess.DEVNULL)

    def test_links_are_resolved_in_guest_component_order(self):
        for name, target in (("rpm", "/bin/rpm-real"), ("rpmdb", "../../alias/../../rpmdb-real")):
            path = self.root / "usr/bin" / name
            path.rename(self.root / ("usr/bin/rpm-real" if name == "rpm" else "usr/rpmdb-real"))
            path.symlink_to(target)
        (self.root / "usr/libexec/inner").mkdir(parents=True)
        (self.root / "alias").symlink_to("usr/libexec/inner")
        (self.root / "bin").symlink_to("usr/bin")
        payload = self.root / "usr/libexec/config"
        payload.write_bytes(b"nonexecutable")
        (self.root / "config").symlink_to("alias/../config")
        self.assertEqual(overlay.resolve(self.root, "/config"), payload)
        self.assertEqual(overlay.resolve(self.root, "bin"), self.root / "usr/bin")
        entries = self.read_archive(self.packed())
        self.assertEqual(entries["config"][0][1], stat.S_IFLNK | 0o777)
        self.assertEqual(entries["config"][1], b"alias/../config")
        self.assertEqual(entries["usr/bin/rpm"][1], b"/bin/rpm-real")

    def test_rejects_illegal_links_outside_bootstrap_tool_paths(self):
        outside = self.base / "outside"
        outside.write_bytes(b"must not be packaged")
        bad = self.root / "bad"
        for target, reason in (
            ("../outside", "escapes the overlay"),
            (str(outside), "missing overlay path"),
            ("nonexistent", "missing overlay path"),
            ("usr/bin/chroot/../rpm", "traverses a non-directory"),
            ("usr/bin/chroot/", "traverses a non-directory"),
            ("bad", "cyclic or too many overlay symlinks"),
        ):
            with self.subTest(target=target):
                bad.symlink_to(target)
                self.assert_rejected(reason)
                bad.unlink()

    def test_bootstrap_tool_must_be_executable(self):
        (self.root / "usr/bin/rpmdb").chmod(0o644)
        self.assert_rejected("expected an executable bootstrap tool at /usr/bin/rpmdb")

    def test_forbidden_paths(self):
        for index, (name, reason) in enumerate((
            ("init", "reserved overlay path"),
            ("obsr/protocol", "reserved overlay path"),
            ("dev/console", "reserved overlay path"),
            ("TRAILER!!!", "reserved overlay path"),
            ("usr/lib/modules/6.4/modules.dep", "kernel modules"),
            ("lib64/arbitrary.ko.xz", "kernel modules"),
            ("etc/shadow", "forbidden overlay path"),
            ("etc/ssh/ssh_host_ed25519_key", "forbidden overlay path"),
            ("root/.ssh/id_rsa", "forbidden overlay path"),
            ("proc/kcore", "forbidden overlay path"),
        )):
            with self.subTest(name=name):
                root = self.make_root(f"forbidden-{index}")
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"forbidden")
                self.assert_rejected(reason, root)

    def test_rejects_mount_point_alias(self):
        (self.root / "buildroot").symlink_to("usr")
        self.assert_rejected("expected a real mount directory: buildroot")

    def test_deterministic_across_insertion_order_and_mtimes(self):
        other = self.make_root("other", reverse=True)
        for path in other.rglob("*"):
            os.utime(path, (123_456, 123_456))
        self.assertEqual(self.packed(), self.packed(other))
