# SPDX-License-Identifier: GPL-2.0-only

from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from sources import (
    _report, download_requirements, fetch, source_descriptors, uninative_requirement, verify_uninative,
)


class DownloadTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.session = SimpleNamespace(top=root, mirror=root / "mirror", dl=root / "downloads")
        self.session.mirror.mkdir()
        self.session.dl.mkdir()

    def planned_download(self, url, **fetchdata):
        fetchdata["method"] = SimpleNamespace(supports_srcrev=lambda: "revisions" in fetchdata)
        with patch("sources._sources", return_value=[(url, SimpleNamespace(**fetchdata))]):
            descriptors = source_descriptors(self.session, None)
        [requirement] = json.loads(json.dumps(download_requirements(self.session, descriptors)))
        return requirement

    def test_full_git_requirements_match_shared_scm_fixture(self):
        fixture_path = (
            Path(__file__).resolve().parents[3]
            / "crates/obsr-yocto/tests/fixtures/scm-mirror-v1.json"
        )
        fixture = json.loads(fixture_path.read_text())
        filename = "git2_example.org.repo.tar.gz"
        git = dict(type="git", names=["src"], mirrortarballs=[filename], shallow=False)
        main = self.planned_download(
            "git://example.org/repo;name=src;branch=main",
            **git, revisions={"src": "b" * 40}, branches={"src": "main"}, nobranch=False,
        )
        detached = self.planned_download(
            "git://example.org/repo;name=src;nobranch=1",
            **git, revisions={"src": "a" * 40}, branches={"src": ""}, nobranch=True,
        )
        for requirement in (main, detached):
            self.assertEqual(requirement["filename"], fixture["filename"])
        self.assertEqual(main["revisions"] + detached["revisions"], fixture["revisions"])

    def test_revision_metadata_follows_primary_git_archive_not_shallow_availability(self):
        url = "git://example.org/repo;branch=main,stable;name=src,aux"
        shallow, full = "native-shallow.tar.gz", "git2_example.org.repo.tar.gz"
        git = dict(
            type="git", mirrortarballs=[shallow, full], shallow=True, shallowtarball=shallow,
            bareclone=True, names=["src", "aux"], nobranch=False,
            revisions={"aux": "a" * 40, "src": "b" * 40},
            branches={"src": "main", "aux": "stable"},
        )
        self.assertEqual(self.planned_download(url, **git, write_shallow_tarballs=True), {
            "filename": shallow, "source_uri": url,
        })
        self.assertEqual(self.planned_download(url, **git, write_shallow_tarballs=False), {
            "filename": full, "source_uri": url, "revisions": [
                {"revision": "b" * 40, "branch": "main"},
                {"revision": "a" * 40, "branch": "stable"},
            ],
        })

    def test_other_scm_mirror_requirements_preserve_native_revision(self):
        hg_archive = "hg_src_example.org_.repo.tar.gz"
        hg_url = "hg://example.org/repo;module=src;name=source"
        self.assertEqual(self.planned_download(
            hg_url, type="hg", mirrortarballs=[hg_archive],
            names=["source"], revisions={"source": "deadbeef"},
        ), {
            "filename": hg_archive, "source_uri": hg_url, "revisions": [{"revision": "deadbeef"}],
        })

    def test_scm_local_archive_with_native_revision_does_not_need_versioning(self):
        svn_archive = "src_example.org_.repo_123_1.tar.gz"
        svn_url = "svn://example.org/repo;module=src;name=source"
        self.assertEqual(self.planned_download(
            svn_url, type="svn", mirrortarballs=[], localpath=self.session.dl / svn_archive,
            sha256_expected=None, names=["source"], revisions={"source": "123"},
        ), {"filename": svn_archive, "source_uri": svn_url})

    def test_uninative_uses_nested_https_requirement_and_verifies_seed(self):
        data = b"native shim"
        sha256 = hashlib.sha256(data).hexdigest()
        archive = "x86_64-nativesdk-libc.tar.xz"
        filename = f"uninative/{sha256}/{archive}"
        values = {
            "BUILD_ARCH": "x86_64",
            "UNINATIVE_TARBALL": archive,
            "UNINATIVE_URL": "http://downloads.example/uninative/",
            "UNINATIVE_DLDIR": str(self.session.dl / "uninative"),
            "uninative_event_fetchloader": "nonempty class handler",
        }
        checksums = {("UNINATIVE_CHECKSUM", "x86_64"): sha256}
        d = SimpleNamespace(
            getVar=lambda key, expand=True: values.get(key),
            getVarFlag=lambda key, flag: checksums.get((key, flag)),
        )
        self.assertEqual(uninative_requirement(self.session, d), {
            "filename": filename,
            "source_uri": f"https://downloads.example/uninative/{archive}",
            "sha256": sha256,
        })
        with self.assertRaisesRegex(ValueError, "missing uninative"):
            verify_uninative(self.session, d)
        path = self.session.mirror / filename
        path.parent.mkdir(parents=True)
        path.write_bytes(data)
        self.assertIsNone(uninative_requirement(self.session, d))
        verify_uninative(self.session, d)
        path.write_bytes(b"wrong bytes")
        with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
            verify_uninative(self.session, d)

    def test_report_only_ordinary_artifacts_not_links_or_fetcher_state(self):
        origin = "https://source.example/archive.tar.gz"
        filename = "archive.tar.gz"
        content = b"archive bytes"
        outside = self.session.mirror / filename
        outside.write_bytes(content)
        artifact = self.session.dl / filename
        requirement = {"filename": filename, "source_uri": origin}

        artifact.symlink_to(outside)
        with self.assertRaises(ValueError):
            _report(self.session, requirement)
        artifact.unlink()
        artifact.hardlink_to(outside)
        with self.assertRaises(ValueError):
            _report(self.session, requirement)
        artifact.unlink()
        (self.session.dl / "linked").symlink_to(self.session.mirror, target_is_directory=True)
        with self.assertRaises(ValueError):
            _report(self.session, {**requirement, "filename": f"linked/{filename}"})
        artifact.write_bytes(content)
        self.assertEqual(_report(self.session, {
            **requirement, "revisions": [{"revision": "a" * 40, "branch": "main"}],
        }), {
            **requirement,
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
        })
        for disallowed in ("archive.done", "archive.lock", "archive.tmp", "git2/archive"):
            with self.subTest(disallowed=disallowed), self.assertRaisesRegex(ValueError, "path"):
                _report(self.session, {**requirement, "filename": disallowed})

    def test_fetch_preserves_good_outputs_and_reports_each_failure_by_pn(self):
        content = b"valid download"
        checksum = hashlib.sha256(content).hexdigest()
        requests = {}
        cases = {}
        for pn in ("a-command-failed", "b-no-output", "c-bad-checksum", "d-bad-git", "z-good"):
            filename = "git2_broken.tar.gz" if pn == "d-bad-git" else pn
            uri = f"https://example.invalid/{filename}"
            if pn == "d-bad-git":
                uri = "git://example.invalid/broken;protocol=https;branch=main"
            record = {"filename": filename, "source_uri": uri}
            if pn not in ("d-bad-git", "b-no-output"):
                record["sha256"] = checksum
            requests[pn] = [record]
            archives = ((filename, False, (("a" * 40, "refs/heads/main"),)),) if pn == "d-bad-git" else ()
            cases[pn] = {filename: (uri, record, archives)}

        tarball = "native.tar.xz"
        requests[""] = [{
            "filename": f"uninative/{checksum}/{tarball}",
            "source_uri": f"https://example.invalid/uninative/{tarball}",
            "sha256": checksum,
        }]
        for requirement in (requests[""][0], requests["z-good"][0]):
            stale = self.session.mirror / requirement["filename"]
            stale.parent.mkdir(parents=True, exist_ok=True)
            stale.write_bytes(b"wrong inherited bytes")
        values = {
            "BUILD_ARCH": "x86_64",
            "UNINATIVE_TARBALL": tarball,
            "UNINATIVE_URL": "https://example.invalid/uninative/",
            "UNINATIVE_DLDIR": str(self.session.dl / "uninative"),
            "uninative_event_fetchloader": "handler",
        }
        config = SimpleNamespace(
            getVar=lambda key, expand=True: values.get(key),
            getVarFlag=lambda key, flag: checksum,
            createCopy=lambda: SimpleNamespace(setVar=lambda key, value: None),
        )
        self.session.request = {"downloads": requests}
        self.session.tinfoil = lambda **kwargs: nullcontext(SimpleNamespace(
            config_data=config,
            get_recipe_file=lambda pn: pn,
            parse_recipe_file=lambda pn: SimpleNamespace(getVar={"PN": pn}.get),
        ))

        def run(*args, on_output):
            pn = args[args.index("-b") + 1]
            filename = requests[pn][0]["filename"]
            if pn != "b-no-output":
                (self.session.dl / filename).write_bytes(content if pn.endswith("good") else b"bad")
            if pn == "a-command-failed":
                on_output(b"ERROR: Fetcher failure using https://example.invalid/?access_token=secret: 404 Not Found")
            return SimpleNamespace(returncode=int(pn == "a-command-failed"))

        self.session.run = run
        modules = {name: ModuleType(name) for name in ("bb.fetch2", "bb.providers", "bb.tinfoil")}

        class FetchError(Exception):
            pass

        def offline_download():
            raise FetchError("origin unavailable")

        modules["bb.fetch2"].BBFetchException = FetchError
        modules["bb.fetch2"].Fetch = lambda *args, **kwargs: SimpleNamespace(download=offline_download)
        modules["bb.providers"].NoProvider = type("NoProvider", (Exception,), {})
        modules["bb.tinfoil"].TinfoilCommandFailed = type("TinfoilCommandFailed", (Exception,), {})
        with patch.dict(sys.modules, modules), patch(
            "sources.source_descriptors", side_effect=lambda s, d: cases[d.getVar("PN")]
        ):
            report = fetch(self.session)

        self.assertEqual(report["downloads"], [{**requests["z-good"][0], "size": len(content)}])
        for pn, message in {
            "": "uninative fetch failed: origin unavailable",
            "a-command-failed": "source not found (HTTP 404)",
            "b-no-output": "did not produce the required download",
            "c-bad-checksum": "SHA256 mismatch",
            "d-bad-git": "missing required revisions",
        }.items():
            with self.subTest(pn=pn):
                self.assertIn(message, report["failures"][pn])
        self.assertNotIn("access_token", report["failures"]["a-command-failed"])
        self.assertNotIn("z-good", report["failures"])

    def test_fetch_publishes_only_archives_satisfying_all_requested_git_revisions(self):
        repo = self.session.top / "union-repo"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()

        def snapshot(label):
            path = self.session.top / f"{label}.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                archive.add(repo / ".git", arcname=".")
            return path

        commit = ("-c", "user.name=Contract", "-c", "user.email=contract@invalid",
                  "commit", "--allow-empty", "-qm")
        git("init", "-q", "-b", "main")
        git(*commit, "first")
        first = git("rev-parse", "HEAD")
        old_archive = snapshot("old")
        git("checkout", "-qb", "other")
        git(*commit, "second")
        second = git("rev-parse", "HEAD")
        both_archive = snapshot("both")
        git("branch", "-D", "main")
        # This still contains both commits, but no longer has main.
        new_archive = snapshot("new")

        filename = "git2_example.invalid.repo.tar.gz"
        content = b"independent benign download"
        records, candidates = {}, {}
        for pn, branch, revision in (("a-old", "main", first), ("b-new", "other", second)):
            uri = f"git://example.invalid/repo;branch={branch}"
            data = SimpleNamespace(
                type="git", names=["default"], mirrortarballs=[filename], shallow=False,
                revisions={"default": revision}, branches={"default": branch}, nobranch=False,
                method=SimpleNamespace(supports_srcrev=lambda: True),
            )
            with patch("sources._sources", return_value=[(uri, data)]):
                candidates[pn] = source_descriptors(self.session, None)
            records[pn] = candidates[pn][filename][1]
        good = {
            "filename": "ordinary.tar.gz",
            "source_uri": "https://example.invalid/ordinary.tar.gz",
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        candidates["z-good"] = {good["filename"]: (good["source_uri"], good, ())}
        self.session.tinfoil = lambda **kwargs: nullcontext(SimpleNamespace(
            get_recipe_file=lambda pn: pn,
            parse_recipe_file=lambda pn: SimpleNamespace(getVar={"PN": pn}.get),
        ))
        modules = {name: ModuleType(name) for name in ("bb.fetch2", "bb.providers", "bb.tinfoil")}
        modules["bb.fetch2"].BBFetchException = type("FetchError", (Exception,), {})
        modules["bb.providers"].NoProvider = type("NoProvider", (Exception,), {})
        modules["bb.tinfoil"].TinfoilCommandFailed = type("TinfoilCommandFailed", (Exception,), {})
        invalid = {**records["b-new"], "source_uri": "https://example.invalid/?secret=private"}
        conflict = {**records["b-new"], "source_uri": "git://example.invalid/elsewhere;branch=other"}
        _, _, archives = candidates["b-new"][filename]
        candidates["b-conflict"] = {filename: (conflict["source_uri"], conflict, archives)}
        records["b-conflict"] = conflict
        cases = (
            ("old", ("a-old",), {"a-old": old_archive}, old_archive, set(), None),
            ("new", ("b-new",), {"b-new": new_archive}, new_archive, set(), old_archive),
            ("stale", ("b-new",), {"b-new": old_archive}, None, {"b-new"}, None),
            ("union", ("a-old", "b-new"), {"a-old": old_archive, "b-new": both_archive},
             both_archive, set(), None),
            ("inherited union", ("a-old", "b-new"), {}, both_archive, set(), both_archive),
            ("overwrite loses branch", ("a-old", "b-new"), {"a-old": old_archive, "b-new": new_archive},
             None, {"a-old", "b-new"}, None),
            ("failed fetch", ("a-old", "b-new"), {"a-old": old_archive, "b-new": None},
             None, {"a-old", "b-new"}, None),
            ("failed selection", ("a-old", "b-new"), {}, None, {"a-old", "b-new"}, None),
            ("conflicting origin", ("a-old", "b-conflict"), {}, None, {"a-old", "b-conflict"}, None),
        )
        with patch.dict(sys.modules, modules), patch(
            "sources.source_descriptors", side_effect=lambda s, d: candidates[d.getVar("PN")]
        ):
            for label, pns, stages, expected, failed, inherited in cases:
                with self.subTest(label=label):
                    path = self.session.dl / filename
                    mirror = self.session.mirror / filename
                    path.unlink(missing_ok=True)
                    mirror.unlink(missing_ok=True)
                    if inherited is not None:
                        shutil.copyfile(inherited, mirror)
                    self.session.request = {"downloads": {
                        pn: [invalid if label == "failed selection" and pn == "b-new" else records[pn]]
                        for pn in pns
                    } | {"z-good": [good]}}

                    def run(*args, on_output):
                        pn = args[args.index("-b") + 1]
                        if pn == "z-good":
                            (self.session.dl / good["filename"]).write_bytes(content)
                        elif stages[pn] is None:
                            return SimpleNamespace(returncode=1)
                        else:
                            shutil.copyfile(stages[pn], path)
                        return SimpleNamespace(returncode=0)

                    self.session.run = run
                    report = fetch(self.session)
                    self.assertEqual(report["schema_version"], 1)
                    self.assertEqual(set(report["failures"]), failed)
                    self.assertNotIn("secret", str(report["failures"]))
                    outputs = [{**good, "size": len(content)}]
                    if expected is not None:
                        outputs.insert(0, {
                            "filename": filename,
                            "source_uri": records[pns[0]]["source_uri"],
                            "sha256": hashlib.sha256(expected.read_bytes()).hexdigest(),
                            "size": expected.stat().st_size,
                        })
                    self.assertEqual(report["downloads"], outputs)

    def test_git_mirror_checks_every_revision_and_its_branch(self):
        repo = self.session.top / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()

        git("init", "-q", "-b", "main")
        commit = ("-c", "user.name=Contract", "-c", "user.email=contract@invalid",
                  "commit", "--allow-empty", "-qm")
        git(*commit, "first")
        first = git("rev-parse", "HEAD")
        git("checkout", "-qb", "other")
        git(*commit, "second")
        second = git("rev-parse", "HEAD")
        git("repack", "-ad")
        git("pack-refs", "--all")
        filename = "git2_repo.tar.gz"
        with tarfile.open(self.session.mirror / filename, "w:gz") as archive:
            archive.add(repo / ".git", arcname=".")
        origin = "git://example.com/repo;name=src,aux;branch=main,other"
        requirement = {"filename": filename, "source_uri": origin}

        def downloads(*revisions):
            archives = ((filename, False, revisions),)
            return download_requirements(self.session, {filename: (origin, requirement, archives)})

        self.assertEqual(downloads((first, "refs/heads/main"), (second, "refs/heads/other")), [])
        self.assertEqual(downloads((first, "refs/heads/main"), (second, None)), [])
        self.assertEqual(downloads((first, "refs/heads/main"), (second, "refs/heads/main")),
                         [requirement])
        self.assertEqual(downloads((first, "refs/heads/main"), ("f" * 40, None)), [requirement])

        shallow_repo = repo.parent / "shallow"
        git("clone", "-q", "--branch=main", "--depth=1", repo.as_uri(), shallow_repo)
        shallow = "gitshallow_repo.tar.gz"
        with tarfile.open(self.session.mirror / shallow, "w:gz") as archive:
            archive.add(shallow_repo / ".git", arcname=".git")
        old_shallow = (shallow, True, ((first, "refs/remotes/origin/main"),))
        old_full = (filename, False, ((first, "refs/heads/main"),))
        bad_shallow = (shallow, True, ((second, "refs/remotes/origin/other"),))
        good_full = (filename, False, ((second, "refs/heads/other"),))
        bad_full = (filename, False, ((second, "refs/heads/main"),))
        shallow_requirement = {**requirement, "filename": shallow}

        for primary, archives, expected in (
            (requirement, (bad_shallow, good_full), []),
            (requirement, (bad_shallow, bad_full), [requirement]),
            (shallow_requirement, (bad_shallow, good_full), [shallow_requirement]),
        ):
            with self.subTest(primary=primary, archives=archives):
                self.assertEqual(download_requirements(self.session, {
                    primary["filename"]: (origin, primary, archives),
                }), expected)
        (self.session.mirror / filename).unlink()
        self.assertEqual(download_requirements(self.session, {
            filename: (origin, requirement, (old_shallow, old_full)),
        }), [])
