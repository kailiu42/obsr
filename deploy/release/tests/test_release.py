# SPDX-License-Identifier: GPL-2.0-or-later

from copy import deepcopy
import gzip
import io
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


RELEASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RELEASE))

import package
import verify


VERSION = "1.2.3"
REPO = "kailiu42/obsr"
COMMIT = "1" * 40
OTHER_COMMIT = "2" * 40
TAG = f"v{VERSION}"
ARCH = "x86_64"
ARM = "aarch64"
MTIME = 1740000000
DIR = stat.S_IFDIR | 0o755
EXEC = stat.S_IFREG | 0o755
FILE = stat.S_IFREG | 0o644
LINK = stat.S_IFLNK | 0o777
LOADER = "/lib64/ld-fixture.so"
LIBRARY = "libfixture.so.1"


def encode(obj):
    return json.dumps(obj).encode("utf-8")


def elf(arch, *, interpreter=None, needed=(), versions=()):
    """Small ELF64 fixture for GNU readelf; it is never executed."""
    machine = {ARCH: 62, ARM: 183}[arch]
    phnum = 1 + bool(interpreter) + bool(needed or versions)
    data = bytearray(64 + 56 * phnum)
    programs = []
    sections = []

    def append(blob, alignment=1):
        data.extend(b"\0" * (-len(data) % alignment))
        offset = len(data)
        data.extend(blob)
        return offset

    if interpreter:
        raw = interpreter.encode() + b"\0"
        programs.append((3, 4, append(raw), len(raw), 1))

    if needed or versions:
        if versions and not needed:
            needed = ("libc.so.6",)
        shstrings = b"\0.shstrtab\0.dynstr\0.dynamic\0.gnu.version_r\0"
        strings = bytearray(b"\0")
        offsets = {}
        for name in (*needed, *versions):
            offsets[name] = len(strings)
            strings.extend(name.encode() + b"\0")
        shoff = append(shstrings)
        dynstr = append(strings)
        tags = [(1, offsets[name]) for name in needed] + [(5, dynstr), (10, len(strings))]
        verneed_offset = 0
        if versions:
            verneed = struct.pack("<HHIII", 1, len(versions), offsets[needed[0]], 16, 0)
            for index, name in enumerate(versions):
                following = 16 if index < len(versions) - 1 else 0
                verneed += struct.pack("<IHHII", 0, 0, index + 2, offsets[name], following)
            verneed_offset = append(verneed, 8)
            tags.extend(((0x6ffffffe, verneed_offset), (0x6fffffff, 1)))
        tags.append((0, 0))
        dynamic = b"".join(struct.pack("<QQ", *tag) for tag in tags)
        dynamic_offset = append(dynamic, 8)
        programs.append((2, 6, dynamic_offset, len(dynamic), 8))
        sections = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (1, 3, 0, 0, shoff, len(shstrings), 0, 0, 1, 0),
            (shstrings.index(b".dynstr"), 3, 2, dynstr, dynstr, len(strings), 0, 0, 1, 0),
            (shstrings.index(b".dynamic"), 6, 3, dynamic_offset, dynamic_offset,
             len(dynamic), 2, 0, 8, 16),
        ]
        if versions:
            sections.append((shstrings.index(b".gnu.version_r"), 0x6ffffffe, 2,
                             verneed_offset, verneed_offset, len(verneed), 2, 1, 8, 0))
    section_offset = append(b"".join(struct.pack("<IIQQQQIIQQ", *s) for s in sections), 8) if sections else 0
    programs.insert(bool(interpreter), (1, 5, 0, len(data), 0x1000))
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    data[:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, machine, 1, 0, 64,
                            section_offset, 0, 64, 56, phnum, 64, len(sections), bool(sections))
    for i, (kind, flags, offset, length, alignment) in enumerate(programs):
        struct.pack_into("<IIQQQQQQ", data, 64 + i * 56, kind, flags,
                         offset, offset, offset, length, length, alignment)
    return bytes(data)


def overlay(arch):
    executable = elf(arch)
    return {
        ".": (DIR, b""),
        "buildroot": (DIR, b""),
        "dev": (DIR, b""),
        "dev/console": (stat.S_IFCHR | 0o600, b""),
        "obsr": (DIR, b""),
        "obsr/profile": (FILE, encode({
            "id": "fixture", "bootstrap_id": "fixture-bootstrap",
            "bootstrap_sha256": "a" * 64, "architecture": arch,
        })),
        "obsr/protocol": (FILE, b'{"version":1,"transport":"af-vsock-3lane-v1","major":1,"minor_min":0,"minor_max":0}'),
        "obsr/runner": (EXEC, executable),
        "obsr/modprobe": (EXEC, elf(arch, interpreter=LOADER, needed=(LIBRARY,))),
        "obsr/mkfs.ext4": (EXEC, executable),
        "proc": (DIR, b""),
        "sys": (DIR, b""),
        "usr": (DIR, b""),
        "usr/bin": (DIR, b""),
        "usr/bin/chroot": (EXEC, executable),
        "usr/bin/rpm": (EXEC, executable),
        "usr/bin/rpmdb": (LINK, b"rpm"),
        "lib64": (LINK, b"/usr/lib64"),
        "usr/lib64": (DIR, b""),
        "usr/lib64/ld-fixture.so": (EXEC, executable),
        f"usr/lib64/{LIBRARY}": (LINK, b"./libfixture.so.1.0"),
        "usr/lib64/libfixture.so.1.0": (FILE, executable),
    }


def newc(entries):
    items = entries.items() if isinstance(entries, dict) else entries
    output = bytearray()
    for ino, (name, (mode, contents)) in enumerate([*items, ("TRAILER!!!", (0, b""))], 1):
        raw_name = name.encode() + b"\0"
        device = (5, 1) if name == "dev/console" else (0, 0)
        fields = (ino, mode, 0, 0, 1, 0, len(contents), 0, 0, *device, len(raw_name), 0)
        output.extend(b"070701" + "".join(f"{field:08x}" for field in fields).encode())
        output.extend(raw_name)
        output.extend(b"\0" * (-len(output) % 4))
        output.extend(contents)
        output.extend(b"\0" * (-len(output) % 4))
    return bytes(output)


def fixture_sources(arch):
    translation = "https://download.opensuse.org"
    src = "rpm-1.0-1.src.rpm"
    packages = {"architecture": arch, "packages": [{
        "name": "rpm", "epoch": "0", "version": "1.0", "release": "1", "arch": arch,
        "license": "GPL-2.0-or-later", "sha256": "a" * 64, "source_rpm": src,
        "url": f"{translation}/distribution/leap/15.6/repo/oss/{arch}/rpm-1.0-1.{arch}.rpm",
    }]}
    rust_commit = "3" * 40
    return packages, {
        "obsr": {"revision": COMMIT, "url": f"https://github.com/{REPO}/tree/{COMMIT}"},
        "rust": {
            "revision": rust_commit, "version": "1.90.0", "target": f"{arch}-unknown-linux-musl",
            "url": "https://static.rust-lang.org/dist/rustc-1.90.0-src.tar.xz",
            "musl_build_recipe": f"https://github.com/rust-lang/rust/tree/{rust_commit}/src/ci/docker",
        },
        "cargo": [{"name": "libc", "version": "0.2.180", "license": "MIT",
                   "url": "https://static.crates.io/crates/libc/libc-0.2.180.crate"}],
        "rpm": {"rpm": {"name": src, "url": f"{translation}/source/distribution/leap/15.6/repo/oss/src/{src}"}},
    }


def asset_name(component, arch=ARCH):
    return f"{component}-{VERSION}-{arch}.tar.gz"


def fixture_attestation(subjects):
    repo = f"https://github.com/{REPO}"
    ref = f"refs/tags/{TAG}"
    workflow = ".github/workflows/release.yml"
    signer = f"{repo}/{workflow}@{ref}"
    return [{"verificationResult": {
        "signature": {"certificate": {
            "subjectAlternativeName": signer, "buildSignerURI": signer,
            "buildSignerDigest": COMMIT, "sourceRepositoryURI": repo,
            "sourceRepositoryDigest": COMMIT, "sourceRepositoryRef": ref,
            "runnerEnvironment": "github-hosted",
        }},
        "statement": {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": name, "digest": {"sha256": digest}}
                        for name, digest in subjects.items()],
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                    "externalParameters": {"workflow": {
                        "ref": ref, "repository": repo, "path": workflow,
                    }},
                    "resolvedDependencies": [{"uri": f"git+{repo}@{ref}",
                                              "digest": {"gitCommit": COMMIT}}],
                    "internalParameters": {"github": {"runner_environment": "github-hosted"}},
                },
                "runDetails": {"builder": {"id": signer}},
            },
        },
    }}]


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.assets = self.temp / "assets"
        self.args = SimpleNamespace(arch=ARCH, mode="package", directory=self.assets, bundle=None,
                                    version=VERSION, commit=COMMIT, repo=REPO, tag=TAG)

    @staticmethod
    def write(root, relative, contents):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
        return path

    def inputs(self, arch=ARCH, *, glibc="2.40", binary=None, runner=None, sources=None):
        binaries = self.temp / f"binaries-{arch}"
        if binary is None:
            binary = elf(arch, interpreter=LOADER, versions=("GLIBC_2.2.5", "GLIBC_2.38"))
        for name in ("obsr-worker", "osc"):
            self.write(binaries, f"bin/{name}", binary)
        for name in ("GPL-2.0.txt", "GPL-3.0.txt", "THIRD-PARTY-LICENSES.html", "libsolv-LICENSE.BSD"):
            self.write(binaries, f"licenses/{name}", b"binary license fixture\n")
        self.write(binaries, "builder-glibc-version", f"{glibc}\n".encode())
        runner_dir = self.temp / f"runner-{arch}"
        self.write(runner_dir, "native-runner.cpio", newc(overlay(arch)) if runner is None else runner)
        self.write(runner_dir, "NOTICE", b"native runner fixture\n")
        self.write(runner_dir, "licenses/OBSR.txt", b"runner license fixture\n")
        self.write(runner_dir, "licenses/cargo/fixture/LICENSE", b"another license fixture\n")
        packages, sources = sources or fixture_sources(arch)
        self.write(runner_dir, "packages.json", encode(packages))
        self.write(runner_dir, "sources.json", encode(sources))
        return SimpleNamespace(**{**vars(self.args), "arch": arch}, mtime=MTIME, out=self.assets,
                               binaries=binaries, runner=runner_dir)

    def build(self, arch=ARCH, **kwargs):
        package.make_packages(self.inputs(arch, **kwargs))

    def checksums(self):
        subjects = {path.name: package.sha256(path) for path in sorted(self.assets.glob("*.tar.gz"))}
        checksum_path = self.write(self.assets, "SHA256SUMS", "".join(
            f"{digest}  {name}\n" for name, digest in subjects.items()
        ).encode())
        return {**subjects, "SHA256SUMS": package.sha256(checksum_path)}

    def build_release(self):
        self.build()
        self.args.mode = "release"
        return self.checksums()

    def rewrite_tar(self, name, transform):
        path = self.assets / asset_name(name)
        with tarfile.open(path, "r:gz") as archive:
            entries = [(member, archive.extractfile(member).read() if member.isfile() else b"")
                       for member in archive]
        with gzip.open(path, "wb") as output, tarfile.open(fileobj=output, mode="w",
                                                          format=tarfile.USTAR_FORMAT) as archive:
            for member, data in transform(entries):
                archive.addfile(member, io.BytesIO(data) if member.isfile() else None)

    def edit_manifest(self, component, edit):
        def transform(entries):
            for member, data in entries:
                if member.name.endswith("/MANIFEST.json"):
                    value = json.loads(data)
                    edit(value)
                    data = encode(value)
                    member.size = len(data)
                yield member, data
        self.rewrite_tar(component, transform)

    def test_cli_package_contract_and_byte_reproducibility(self):
        inputs = self.inputs()
        identity = ["--arch", ARCH, "--version", VERSION, "--repo", REPO, "--tag", TAG,
                    "--commit", COMMIT]
        flags = [*identity, "--mtime", str(MTIME), "--binaries", str(inputs.binaries),
                 "--runner", str(inputs.runner)]
        for out in (self.assets, self.temp / "second"):
            subprocess.run([sys.executable, "-B", RELEASE / "package.py", *flags,
                            "--out", str(out)], check=True)
            subprocess.run([sys.executable, "-B", RELEASE / "verify.py", "package", *identity,
                            str(out)], check=True)
        for component in ("obsr-worker", "obsr-osc", "obsr-native-runner"):
            filename = asset_name(component)
            path = self.assets / filename
            self.assertEqual(path.read_bytes(), (self.temp / "second" / filename).read_bytes())
            self.assertEqual(path.read_bytes()[:8], b"\x1f\x8b\x08\0\0\0\0\0")
            with tarfile.open(path, "r:gz") as archive:
                members = archive.getmembers()
                self.assertEqual(members[0].name, filename.removesuffix(".tar.gz"))
                self.assertEqual([m.name for m in members], sorted(m.name for m in members))
                self.assertEqual({(m.uid, m.gid, m.mtime) for m in members}, {(0, 0, MTIME)})
                self.assertEqual(
                    {m.name.partition("/")[2]: m.mode for m in members
                     if m.name.startswith(members[0].name + "/bin/") and m.isfile()},
                    {} if component == "obsr-native-runner" else {
                        "bin/obsr-worker" if component == "obsr-worker" else "bin/osc": 0o755,
                    },
                )

    def test_flat_signed_release_contract(self):
        subjects = self.build_release()
        # gh is the signature verifier. Its verified JSON contains the full
        # signed statement even when invoked for only one of the subjects.
        bundle = self.write(self.temp, f"obsr-{VERSION}.sigstore.json", b"bundle fixture")
        self.args.bundle = bundle
        real_run = subprocess.run

        def run(argv, **kwargs):
            if argv[0] == "gh":
                return SimpleNamespace(stdout=encode(fixture_attestation(subjects)))
            return real_run(argv, **kwargs)

        with patch.object(verify.subprocess, "run", side_effect=run) as commands:
            verify.verify(self.args)
        gh_calls = [call for call in commands.call_args_list if call.args[0][0] == "gh"]
        self.assertEqual({Path(call.args[0][3]).name for call in gh_calls}, subjects.keys())
        for call in gh_calls:
            command = call.args[0]
            self.assertTrue(call.kwargs["check"])
            for flag, expected in {
                "--bundle": str(bundle), "--format": "json", "--repo": REPO,
                "--source-ref": f"refs/tags/{TAG}", "--source-digest": COMMIT,
                "--signer-digest": COMMIT, "--signer-workflow": f"{REPO}/.github/workflows/release.yml",
            }.items():
                self.assertEqual(command[command.index(flag) + 1], expected)
            self.assertIn("--deny-self-hosted-runners", command)

    def test_release_inventory_rejects_a_missing_package(self):
        self.build_release()
        osc = self.assets / asset_name("obsr-osc")
        osc.unlink()
        with self.assertRaisesRegex(ValueError, "missing:.*obsr-osc"):
            verify.verify(self.args)

    def test_release_inventory_rejects_an_extra_hidden_asset(self):
        self.build_release()
        self.write(self.assets, ".extra.tar.gz", b"unexpected")
        with self.assertRaisesRegex(ValueError, r"unexpected:.*\.extra"):
            verify.verify(self.args)

    def test_arm_packages_verify_locally_but_are_not_a_release(self):
        self.build(ARM)
        self.args.arch = ARM
        verify.verify(self.args)
        self.args.mode = "release"
        self.checksums()
        with self.assertRaisesRegex(ValueError, "missing:.*x86_64.*unexpected:.*aarch64"):
            verify.verify(self.args)

    def test_duplicate_package_name_never_overwrites_existing_archive(self):
        self.build()
        path = self.assets / asset_name("obsr-native-runner")
        original = path.read_bytes()
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(path.read_bytes(), original)

    def test_asset_cannot_be_a_symlink(self):
        self.build()
        path = self.assets / asset_name("obsr-osc")
        saved = self.temp / path.name
        path.rename(saved)
        path.symlink_to(saved)
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            verify.verify(self.args)

    def test_bad_checksum_inventory_and_digest(self):
        self.build_release()
        sums = self.assets / "SHA256SUMS"
        lines = sums.read_bytes().splitlines(keepends=True)
        for bad, diagnostic in (
            ([*lines[:-1], lines[0]], "duplicate SHA256SUMS"),
            (lines[:-1], "malformed SHA256SUMS"),
            ([*lines, lines[0]], "extra SHA256SUMS"),
            ([lines[0][:66] + b"unknown.tar.gz\n", *lines[1:]], "unknown.*SHA256SUMS"),
            ([b"0" * 64 + lines[0][64:], *lines[1:]], "digest mismatch"),
        ):
            with self.subTest(diagnostic=diagnostic):
                sums.write_bytes(b"".join(bad))
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify.verify(self.args)

    def test_mixed_manifests(self):
        self.build_release()
        path = self.assets / asset_name("obsr-osc")
        original = path.read_bytes()
        for field, value in (("version", "1.2.4"), ("commit", OTHER_COMMIT), ("arch", ARM),
                             ("tag", "v1.2.4"), ("repo", "other/repo"), ("files", {})):
            with self.subTest(field=field):
                path.write_bytes(original)
                self.edit_manifest("obsr-osc", lambda m: m.update({field: value}))
                self.checksums()
                with self.assertRaisesRegex(ValueError, "MANIFEST.json identity or file"):
                    verify.verify(self.args)

    def test_manifest_binds_payload_digests(self):
        self.build()

        def transform(entries):
            for member, data in entries:
                if member.name.endswith("/worker.example.yaml"):
                    data = b"edited worker configuration\n"
                    member.size = len(data)
                yield member, data

        self.rewrite_tar("obsr-worker", transform)
        with self.assertRaisesRegex(ValueError, "MANIFEST.json identity or file"):
            verify.verify(self.args)

    def test_tar_unsafe_names_links_and_duplicates(self):
        self.build()
        path = self.assets / asset_name("obsr-osc")
        original = path.read_bytes()
        root = path.name.removesuffix(".tar.gz")

        def entry(name, kind=tarfile.REGTYPE):
            member = tarfile.TarInfo(name)
            member.type = kind
            member.mtime = MTIME
            if kind in (tarfile.LNKTYPE, tarfile.SYMTYPE):
                member.linkname = "../../outside"
            return member, b""

        for added, diagnostic in (
            (entry(f"{root}/../escape"), "unsafe archive path"),
            (entry("/absolute"), "unsafe archive path"),
            (entry(f"{root}/link", tarfile.SYMTYPE), "unsupported tar member"),
            (entry(f"{root}/hardlink", tarfile.LNKTYPE), "unsupported tar member"),
            (entry(f"{root}/bin/osc"), "duplicate tar member"),
            (entry(f"{root}/unexpected"), "unexpected payload file"),
            (entry(f"{root}/other/payload"), "missing tar parent directory"),
        ):
            with self.subTest(name=added[0].name):
                path.write_bytes(original)
                self.rewrite_tar("obsr-osc", lambda entries: [*entries, added])
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify.verify(self.args)

    def test_tar_trailing_second_archive_and_truncated_gzip(self):
        self.build()
        path = self.assets / asset_name("obsr-osc")
        original = path.read_bytes()
        path.write_bytes(original + original)
        with self.assertRaisesRegex(ValueError, "after the tar terminator"):
            verify.verify(self.args)
        path.write_bytes(original[:-4])
        with self.assertRaisesRegex(ValueError, "end-of-stream"):
            verify.verify(self.args)

    def test_wrong_elf_architecture_and_actual_glibc_requirements(self):
        for binary, glibc, diagnostic in (
            (elf(ARM, interpreter=LOADER, versions=("GLIBC_2.38",)), "2.40", "x86_64 ELF64"),
            (elf(ARCH, interpreter=LOADER, versions=("GLIBC_2.9", "GLIBC_2.41")),
             "2.40", "above builder glibc"),
            (elf(ARCH, interpreter=LOADER, versions=("GLIBC_PRIVATE", "GLIBC_2.38")),
             "2.40", "private GLIBC"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.build(binary=binary, glibc=glibc)
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify.verify(self.args)
                for path in self.assets.iterdir():
                    path.unlink()

    def test_invalid_runner_container_and_reserved_payloads(self):
        entries = overlay(ARCH)
        original = newc(entries)
        invalid = [
            (gzip.compress(original), "uncompressed newc"),
            (b"070702" + original[6:], "uncompressed newc"),
            (original[:-1], "truncated"),
            (original + original, "data following"),
            (newc([*entries.items(), ("obsr/profile", entries["obsr/profile"])]), "duplicate newc"),
            (newc([*entries.items(), ("obsr/protocol", entries["obsr/protocol"])]), "duplicate newc"),
        ]
        for name in ("boot/vmlinuz-6", "Image.gz", "initrd.img", "usr/lib64/modules", "x.ko.xz", "init", "usr/bin/init"):
            invalid.append((newc([*entries.items(), (name, (FILE, b"x"))]), "forbidden kernel"))
        for runner, diagnostic in invalid:
            with self.subTest(diagnostic=diagnostic):
                self.build(runner=runner)
                try:
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        verify.verify(self.args)
                finally:
                    for path in self.assets.iterdir():
                        path.unlink()

    def test_runner_profile_elf_and_runtime_closure(self):
        original = overlay(ARCH)
        for path, replacement, diagnostic in (
            ("obsr/profile", overlay(ARM)["obsr/profile"], "runner profile for x86_64"),
            ("obsr/protocol", (FILE, b'{"version":true}'), "invalid runner protocol"),
            ("usr/bin/rpm", (EXEC, elf(ARM)), "x86_64 ELF64"),
            ("usr/bin/chroot", None, "missing runner tool"),
            ("usr/bin/rpmdb", (LINK, b"../../.."), "symlink escapes"),
            ("usr/bin/rpmdb", (LINK, b"rpmdb"), "symlink loop"),
            ("obsr/modprobe", (EXEC, elf(ARCH, interpreter="/lib64/missing.so")), "missing PT_INTERP"),
            ("obsr/modprobe", (EXEC, elf(ARCH, needed=("missing.so",))), "missing DT_NEEDED"),
            ("usr/lib64/libfixture.so.1.0", (FILE, b"not an ELF"), "DT_NEEDED.*not an ELF"),
            ("obsr/runner", (EXEC, elf(ARCH, needed=(LIBRARY,))), "runner agent must be static"),
        ):
            with self.subTest(path=path, diagnostic=diagnostic):
                entries = original.copy()
                if replacement is None:
                    del entries[path]
                else:
                    entries[path] = replacement
                self.build(runner=newc(entries))
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify.verify(self.args)
                for asset in self.assets.iterdir():
                    asset.unlink()

    def test_runner_source_metadata_is_bound_to_the_build(self):
        for record, key, value, diagnostic in (
            ("obsr", "revision", OTHER_COMMIT, "runner source revision"),
            ("obsr", "url", "https://example.test/source", "runner source revision"),
            ("rust", "target", f"{ARM}-unknown-linux-musl", "Rust source metadata"),
            ("rpm", "rpm", None, "RPM sources do not match"),
            (None, "architecture", ARM, "packages metadata for x86_64"),
        ):
            with self.subTest(record=record, key=key):
                packages, sources = fixture_sources(ARCH)
                target = packages if record is None else sources[record]
                target[key] = value
                self.build(sources=(packages, sources))
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify.verify(self.args)
                for asset in self.assets.iterdir():
                    asset.unlink()

    def test_signed_subject_and_source_policy_rejects_inconsistency(self):
        subjects = self.build_release()
        original = fixture_attestation(subjects)
        for key, wrong in (
            ("subjectAlternativeName", f"https://github.com/{REPO}/.github/workflows/release.yml.attacker.yml@refs/tags/{TAG}"),
            ("sourceRepositoryURI", "https://github.com/wrong/repo"),
            ("sourceRepositoryRef", "refs/tags/v1.2.4"),
            ("sourceRepositoryDigest", OTHER_COMMIT),
            ("buildSignerDigest", OTHER_COMMIT),
            ("runnerEnvironment", "self-hosted"),
        ):
            with self.subTest(key=key):
                altered = deepcopy(original)
                altered[0]["verificationResult"]["signature"]["certificate"][key] = wrong
                with self.assertRaisesRegex(ValueError, "verified certificate"):
                    verify.verify_statement(altered, self.args, subjects)
        for change in (
            lambda s: s.pop(),
            lambda s: s.append({"name": asset_name("obsr-osc", ARM),
                                "digest": {"sha256": "0" * 64}}),
            lambda s: s[0].update(name=asset_name("obsr-osc", ARM)),
            lambda s: s[0].update(name=s[1]["name"], digest=s[1]["digest"]),
            lambda s: s[0].update(digest={"sha256": "0" * 64}),
        ):
            altered = deepcopy(original)
            change(altered[0]["verificationResult"]["statement"]["subject"])
            with self.assertRaisesRegex(ValueError, "signed release"):
                verify.verify_statement(altered, self.args, subjects)
        altered = deepcopy(original)
        workflow = altered[0]["verificationResult"]["statement"]["predicate"]["buildDefinition"]
        workflow["externalParameters"]["workflow"]["path"] = ".github/workflows/images.yml"
        with self.assertRaisesRegex(ValueError, "signed release source"):
            verify.verify_statement(altered, self.args, subjects)


if __name__ == "__main__":
    unittest.main()
