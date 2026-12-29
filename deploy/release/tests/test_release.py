# SPDX-License-Identifier: GPL-2.0-or-later

from copy import deepcopy
import gzip
import hashlib
import io
import json
from pathlib import Path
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
LOADER = "/lib64/ld-fixture.so"
LIBRARY = "libfixture.so.1"


def encode(obj):
    return json.dumps(obj).encode("utf-8")


def elf(arch, *, interpreter=None, needed=(), versions=(), embedded=b"",
        dynamic=False, load_flags=5):
    """Small ELF64 fixture for GNU readelf; it is never executed."""
    machine = {ARCH: 62, ARM: 183}[arch]
    dynamic = dynamic or bool(needed or versions)
    phnum = 1 + bool(interpreter) + dynamic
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

    if dynamic:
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
        dynamic_data = b"".join(struct.pack("<QQ", *tag) for tag in tags)
        dynamic_offset = append(dynamic_data, 8)
        programs.append((2, 6, dynamic_offset, len(dynamic_data), 8))
        sections = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (1, 3, 0, 0, shoff, len(shstrings), 0, 0, 1, 0),
            (shstrings.index(b".dynstr"), 3, 2, dynstr, dynstr, len(strings), 0, 0, 1, 0),
            (shstrings.index(b".dynamic"), 6, 3, dynamic_offset, dynamic_offset,
             len(dynamic_data), 2, 0, 8, 16),
        ]
        if versions:
            sections.append((shstrings.index(b".gnu.version_r"), 0x6ffffffe, 2,
                             verneed_offset, verneed_offset, len(verneed), 2, 1, 8, 0))
    append(embedded, 8)
    load_size = len(data)
    section_offset = append(b"".join(struct.pack("<IIQQQQIIQQ", *s) for s in sections), 8) if sections else 0
    programs.insert(bool(interpreter), (1, load_flags, 0, load_size, 0x1000))
    ident = b"\x7fELF\x02\x01\x01" + b"\0" * 9
    data[:64] = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, machine, 1, 0, 64,
                            section_offset, 0, 64, 56, phnum, 64, len(sections), bool(sections))
    for i, (kind, flags, offset, length, alignment) in enumerate(programs):
        struct.pack_into("<IIQQQQQQ", data, 64 + i * 56, kind, flags,
                         offset, offset, offset, length, length, alignment)
    return bytes(data)


def host_elf(arch, agent, *, versions=("GLIBC_2.2.5", "GLIBC_2.38"), load_flags=5):
    return elf(arch, interpreter=LOADER, embedded=agent,
               versions=versions, load_flags=load_flags)


def without_sections(binary):
    data = bytearray(binary)
    struct.pack_into("<Q", data, 40, 0)  # e_shoff
    struct.pack_into("<HH", data, 60, 0, 0)  # e_shnum, e_shstrndx
    return bytes(data)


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

    def inputs(self, arch=ARCH, *, glibc="2.40", binary=None, agent=None, out=None):
        binaries = self.temp / f"binaries-{arch}"
        if agent is None:
            agent = elf(arch, dynamic=True)
        if binary is None:
            binary = host_elf(arch, agent)
        for name in ("obsr-worker", "osc"):
            self.write(binaries, f"bin/{name}", binary)
        for name in ("GPL-2.0.txt", "GPL-3.0.txt", "THIRD-PARTY-LICENSES.html", "libsolv-LICENSE.BSD"):
            self.write(binaries, f"licenses/{name}", b"binary license fixture\n")
        self.write(binaries, "builder-glibc-version", f"{glibc}\n".encode())
        agent_path = self.write(self.temp, f"guest-{arch}", agent)
        return SimpleNamespace(**{**vars(self.args), "arch": arch}, mtime=MTIME,
                               out=self.assets if out is None else out, binaries=binaries,
                               agent=agent_path)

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
        self.build(ARM, glibc="2.41")
        self.args.mode = "release"
        return self.checksums()

    def rewrite_tar(self, name, transform, arch=ARCH):
        path = self.assets / asset_name(name, arch)
        with tarfile.open(path, "r:gz") as archive:
            entries = [(member, archive.extractfile(member).read() if member.isfile() else b"")
                       for member in archive]
        with gzip.open(path, "wb") as output, tarfile.open(fileobj=output, mode="w",
                                                          format=tarfile.USTAR_FORMAT) as archive:
            for member, data in transform(entries):
                archive.addfile(member, io.BytesIO(data) if member.isfile() else None)

    def edit_manifest(self, component, edit, arch=ARCH):
        def transform(entries):
            for member, data in entries:
                if member.name.endswith("/MANIFEST.json"):
                    value = json.loads(data)
                    edit(value)
                    data = encode(value)
                    member.size = len(data)
                yield member, data
        self.rewrite_tar(component, transform, arch)

    def replace_osc(self, binary, record, arch=ARCH):
        # Bind the replacement in the tar manifest so failures are due to
        # independent ELF and embedded-agent checks, not the outer file hash.
        def transform(entries):
            for member, data in entries:
                if member.name.endswith("/bin/osc"):
                    data = binary
                elif member.name.endswith("/MANIFEST.json"):
                    value = json.loads(data)
                    value["files"]["bin/osc"] = hashlib.sha256(binary).hexdigest()
                    value["embedded_agent"].update(record)
                    data = encode(value)
                member.size = len(data)
                yield member, data
        self.rewrite_tar("obsr-osc", transform, arch)

    def incoming(self):
        root = self.temp / "incoming"
        for arch in (ARCH, ARM):
            self.build(arch, out=root / f"release-{arch}")
        return root

    def test_cli_package_contract_and_byte_reproducibility(self):
        inputs = self.inputs()
        identity = ["--arch", ARCH, "--version", VERSION, "--repo", REPO, "--tag", TAG,
                    "--commit", COMMIT]
        flags = [*identity, "--mtime", str(MTIME), "--binaries", str(inputs.binaries),
                 "--agent", str(inputs.agent)]
        for out in (self.assets, self.temp / "second"):
            subprocess.run([sys.executable, "-B", RELEASE / "package.py", *flags,
                            "--out", str(out)], check=True)
            subprocess.run([sys.executable, "-B", RELEASE / "verify.py", "package", *identity,
                            str(out)], check=True)
        for component in ("obsr-worker", "obsr-osc"):
            filename = asset_name(component)
            path = self.assets / filename
            self.assertEqual(path.read_bytes(), (self.temp / "second" / filename).read_bytes())
            self.assertEqual(path.read_bytes()[:8], b"\x1f\x8b\x08\0\0\0\0\0")
            with tarfile.open(path, "r:gz") as archive:
                members = archive.getmembers()
                self.assertEqual(members[0].name, filename.removesuffix(".tar.gz"))
                self.assertEqual([m.name for m in members], sorted(m.name for m in members))
                self.assertEqual({(m.uid, m.gid, m.mtime) for m in members}, {(0, 0, MTIME)})
                binary = "bin/obsr-worker" if component == "obsr-worker" else "bin/osc"
                root = members[0].name
                member = archive.getmember(f"{root}/{binary}")
                self.assertEqual(member.mode, 0o755)
                manifest = json.load(archive.extractfile(f"{root}/MANIFEST.json"))
                agent = inputs.agent.read_bytes()
                record = manifest["embedded_agent"]
                host = archive.extractfile(member).read()
                self.assertEqual(record, {"offset": host.index(agent), "length": len(agent),
                                          "sha256": hashlib.sha256(agent).hexdigest()})

    def test_collect_and_independently_verify_dual_arch_release(self):
        root = self.incoming()
        identity = ["--version", VERSION, "--repo", REPO, "--tag", TAG, "--commit", COMMIT]
        verifier = [sys.executable, "-B", RELEASE / "verify.py"]
        subprocess.run([*verifier, "collect", *identity, str(root), "--out", str(self.assets)], check=True)
        subprocess.run([*verifier, "release", *identity, str(self.assets)], check=True)
        names = sorted(asset_name(name, arch)
                       for arch in (ARCH, ARM) for name in ("obsr-osc", "obsr-worker"))
        self.assertEqual(sorted(path.name for path in self.assets.iterdir()), ["SHA256SUMS", *names])
        expected = []
        for name in names:
            arch = name.rsplit("-", 1)[-1].removesuffix(".tar.gz")
            payload = (root / f"release-{arch}" / name).read_bytes()
            self.assertEqual((self.assets / name).read_bytes(), payload)
            expected.append(f"{hashlib.sha256(payload).hexdigest()}  {name}\n".encode())
        self.assertEqual((self.assets / "SHA256SUMS").read_bytes(), b"".join(expected))

    def test_collect_rejects_mixed_artifact_inventories_symlinks_and_collisions(self):
        root = self.incoming()
        args = SimpleNamespace(**{**vars(self.args), "mode": "collect"},
                               incoming=root, out=self.assets)
        folder = root / f"release-{ARCH}"
        osc = folder / asset_name("obsr-osc")
        payload = osc.read_bytes()
        osc.unlink()
        with self.assertRaisesRegex(ValueError, "missing:.*obsr-osc"):
            verify.verify(args)
        saved = self.write(self.temp, osc.name, payload)
        osc.symlink_to(saved)
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            verify.verify(args)
        osc.unlink()
        osc.write_bytes(payload)
        for name in (asset_name("obsr-native-runner"), asset_name("obsr-osc", ARM)):
            bad = self.write(folder, name, payload)
            with self.assertRaisesRegex(ValueError, f"unexpected:.*{name}"):
                verify.verify(args)
            bad.unlink()
        extra = root / "extra"
        extra.mkdir()
        with self.assertRaisesRegex(ValueError, "unexpected:.*extra"):
            verify.verify(args)
        extra.rmdir()
        saved_dir = self.temp / "saved-arch"
        folder.rename(saved_dir)
        with self.assertRaisesRegex(ValueError, "missing:.*release-x86_64"):
            verify.verify(args)
        folder.symlink_to(saved_dir, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "not a real directory"):
            verify.verify(args)
        folder.unlink()
        saved_dir.rename(folder)
        collision = self.write(self.assets, osc.name, b"existing")
        with self.assertRaisesRegex(ValueError, "unexpected:.*obsr-osc"):
            verify.verify(args)
        self.assertEqual(collision.read_bytes(), b"existing")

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

    def test_release_inventory_rejects_an_extra_hidden_asset_or_old_runner(self):
        self.build_release()
        for name in (".extra.tar.gz", asset_name("obsr-native-runner")):
            with self.subTest(name=name):
                extra = self.write(self.assets, name, b"unexpected")
                with self.assertRaisesRegex(ValueError, f"unexpected:.*{name}"):
                    verify.verify(self.args)
                extra.unlink()

    def test_arm_packages_verify_locally_but_are_not_a_release(self):
        self.build(ARM)
        self.args.arch = ARM
        verify.verify(self.args)
        self.args.mode = "release"
        self.checksums()
        with self.assertRaisesRegex(ValueError, "missing:.*x86_64"):
            verify.verify(self.args)

    def test_duplicate_package_name_never_overwrites_existing_archive(self):
        self.build()
        path = self.assets / asset_name("obsr-osc")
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
        with self.assertRaisesRegex(ValueError, "x86_64 ELF64"):
            self.build(binary=host_elf(ARM, elf(ARCH)))
        self.build()
        self.replace_osc(host_elf(ARM, elf(ARCH)), {})
        with self.assertRaisesRegex(ValueError, "x86_64 ELF64"):
            verify.verify(self.args)
        for path in self.assets.iterdir():
            path.unlink()

        agent = elf(ARCH)
        for binary, glibc, diagnostic in (
            (host_elf(ARCH, agent, versions=("GLIBC_2.9", "GLIBC_2.41")),
             "2.40", "above builder glibc"),
            (host_elf(ARCH, agent, versions=("GLIBC_PRIVATE", "GLIBC_2.38")),
             "2.40", "private GLIBC"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.build(binary=binary, glibc=glibc, agent=agent)
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify.verify(self.args)
                for path in self.assets.iterdir():
                    path.unlink()

    def test_packager_requires_complete_static_agent_of_the_same_isa(self):
        agent = elf(ARCH, dynamic=True)
        for supplied, diagnostic in (
            (elf(ARM), "x86_64 ELF64"),
            (elf(ARCH, interpreter=LOADER), "PT_INTERP"),
            (without_sections(elf(ARCH, needed=(LIBRARY,))), "DT_NEEDED"),
            (agent[:-1], "truncated"),
        ):
            with self.subTest(diagnostic=diagnostic):
                with self.assertRaisesRegex(ValueError, diagnostic):
                    self.build(agent=supplied)
        for host in (host_elf(ARCH, agent[:-1]), host_elf(ARCH, b"") + agent,
                     host_elf(ARCH, agent, load_flags=7), host_elf(ARCH, agent, load_flags=1)):
            with self.assertRaisesRegex(ValueError, "complete embedded agent not found"):
                self.build(agent=agent, binary=host)

    def test_verifier_checks_embedded_bounds_permissions_structure_and_digest(self):
        self.build()
        path = self.assets / asset_name("obsr-osc")
        original = path.read_bytes()
        agent = elf(ARCH, dynamic=True)
        different_agent = elf(ARCH, embedded=b"different")
        for replacement, limit, location, digest, diagnostic in (
            (agent, 63, "valid", None, "truncated.*ELF header"),
            (agent, 100, "valid", None, "truncated.*ELF data"),
            (agent, 64 + 2 * 56, "valid", None, "truncated.*ELF data"),
            (agent, len(agent) - 1, "valid", None, "truncated.*ELF data"),
            (agent, None, "outside", None, "outside a readable, non-writable PT_LOAD"),
            (agent, None, "writable", None, "outside a readable, non-writable PT_LOAD"),
            (agent, None, "past-end", None, "out of bounds"),
            (elf(ARM), None, "valid", None, "x86_64 ELF64"),
            (elf(ARCH, interpreter=LOADER), None, "valid", None, "PT_INTERP"),
            (without_sections(elf(ARCH, needed=(LIBRARY,))), None, "valid", None, "DT_NEEDED"),
            (different_agent, None, "valid", hashlib.sha256(agent).hexdigest(), "digest mismatch"),
        ):
            with self.subTest(location=location, diagnostic=diagnostic):
                path.write_bytes(original)
                binary = (host_elf(ARCH, b"") + replacement if location == "outside" else
                          host_elf(ARCH, replacement, load_flags=7 if location == "writable" else 5))
                recorded = replacement[:limit]
                offset = len(binary) if location == "past-end" else binary.index(replacement)
                self.replace_osc(binary, {"offset": offset, "length": len(recorded),
                                          "sha256": digest or hashlib.sha256(recorded).hexdigest()})
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify.verify(self.args)

    def test_release_requires_matching_glibc_and_agent_within_each_arch(self):
        self.build_release()
        path = self.assets / asset_name("obsr-osc", ARM)
        original = path.read_bytes()
        self.edit_manifest("obsr-osc", lambda m: m.update(glibc="2.40"), ARM)
        self.checksums()
        with self.assertRaisesRegex(ValueError, "glibc versions differ for aarch64"):
            verify.verify(self.args)
        path.write_bytes(original)
        replacement = elf(ARM, embedded=b"different aarch64 agent")
        binary = host_elf(ARM, replacement)
        self.replace_osc(binary, {"offset": binary.index(replacement), "length": len(replacement),
                                  "sha256": hashlib.sha256(replacement).hexdigest()}, ARM)
        self.checksums()
        with self.assertRaisesRegex(ValueError, "agent digests differ for aarch64"):
            verify.verify(self.args)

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
            lambda s: s.append({"name": asset_name("obsr-native-runner"),
                                "digest": {"sha256": "0" * 64}}),
            lambda s: s[0].update(name=asset_name("obsr-native-runner")),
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
