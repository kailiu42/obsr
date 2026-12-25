# SPDX-License-Identifier: GPL-2.0-only

import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from build import _artifacts, _units


class BuildResultsTests(unittest.TestCase):
    def test_partial_failure_keeps_independent_success_and_identifies_transitive_blocker(self):
        names = ("broken", "middle", "leaf", "independent")
        hashes = {unit: str(i) * 64 for i, unit in enumerate(names)}
        graph = {
            "tids": {unit: (unit, "do_compile") for unit in names},
            "deps": {"broken": set(), "middle": {"broken"},
                     "leaf": {"middle"}, "independent": set()},
        }
        units = _units(graph, hashes, ["broken", "leaf", "independent"],
                       {"independent"}, {"broken": 7}, 1)
        def signature(unit):
            return hashlib.sha256(f'[["do_compile","{hashes[unit]}"]]'.encode()).hexdigest()

        self.assertEqual({unit["unit"]: unit["status"] for unit in units}, {
            "broken": {"code": "failed", "actual_signature": signature("broken"),
                       "details": "do_compile failed (exit 7)"},
            "independent": {"code": "succeeded", "actual_signature": signature("independent")},
            "leaf": {"code": "blocked", "dependency": "broken"},
        })

    def test_stages_only_regular_outputs_with_a_unique_manifest_owner(self):
        with TemporaryDirectory() as raw:
            top = Path(raw)
            deploy = top / "deploy"
            deploy.mkdir()
            image = deploy / "image.bin"
            image.write_bytes(b"deployed bytes")
            (deploy / "latest.bin").symlink_to(image.name)
            manifests = top / "sstate-control"
            manifests.mkdir()
            receipts = top / "receipts"
            receipts.mkdir()

            def write_manifest(pn):
                name = manifests / f"manifest-test-arch-{pn}"
                with (manifests / "index-test-arch").open("a", encoding="utf-8") as index:
                    index.write(f"{top / pn}.stamp {name} {top / pn}\n")
                name.with_suffix(".deploy").write_text(f"{image}\n", encoding="utf-8")

            write_manifest("image-a")
            data = {"DEPLOY_DIR": str(deploy), "SSTATE_MANIFESTS": str(manifests),
                    "DEPLOY_DIR_RPM": str(deploy / "rpm")}
            s = SimpleNamespace(top=top, artifacts=top / "artifacts")
            d = SimpleNamespace(getVar=data.get)
            pns = {"image-a": "image-a", "image-b": "image-b"}
            graph = {"tids": {pn: (pn, "do_deploy") for pn in ("image-a", "image-b")}}
            self.assertEqual(_artifacts(s, d, pns, graph, {"image-a", "image-b"}, receipts), [{
                "unit": "image-a", "path": "image.bin", "size": 14,
                "sha256": hashlib.sha256(b"deployed bytes").hexdigest(),
            }])
            self.assertEqual((s.artifacts / image.name).read_bytes(), b"deployed bytes")
            self.assertFalse((s.artifacts / "latest.bin").exists())

            write_manifest("image-b")
            with self.assertRaisesRegex(RuntimeError, "ambiguous deployment ownership"):
                _artifacts(s, d, pns, graph, {"image-a", "image-b"}, receipts)

    def test_runtime_license_receipts_do_not_authorize_unlisted_files(self):
        with TemporaryDirectory() as raw:
            top = Path(raw)
            deploy = top / "deploy"
            directory = deploy / "licenses" / "real-worker-image-name"
            directory.mkdir(parents=True)
            receipts = top / "receipts"
            receipts.mkdir()
            tid = "/test/image.bb:do_rootfs"
            names = {"license.manifest", "package.manifest"}
            paths = [directory / name for name in sorted(names)]
            (receipts / "rootfs").write_text(json.dumps([tid, list(map(str, paths))]))
            for path in paths:
                path.touch()
            data = {"DEPLOY_DIR": str(deploy), "SSTATE_MANIFESTS": str(top / "sstate-control"),
                    "DEPLOY_DIR_RPM": str(deploy / "rpm")}
            s = SimpleNamespace(top=top, artifacts=top / "artifacts")
            d = SimpleNamespace(getVar=data.get)
            pns = {"image": "image"}
            graph = {"tids": {tid: ("image", "do_rootfs")}}
            artifacts = _artifacts(s, d, pns, graph, {"image"}, receipts)
            self.assertEqual({Path(artifact["path"]).name for artifact in artifacts}, names)
            (directory / "unexpected.manifest").touch()
            with self.assertRaisesRegex(RuntimeError, r"no owner: .*unexpected\.manifest"):
                _artifacts(s, d, pns, graph, {"image"}, receipts)
