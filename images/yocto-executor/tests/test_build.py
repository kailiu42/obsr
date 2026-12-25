# SPDX-License-Identifier: GPL-2.0-only

from contextlib import nullcontext
import hashlib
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
        plan = {"units": [{"unit": unit, "signature": str(i) * 64}
                          for i, unit in enumerate(names)]}
        graph = {
            "tids": {unit: (unit, "do_compile") for unit in names},
            "deps": {"broken": set(), "middle": {"broken"},
                     "leaf": {"middle"}, "independent": set()},
        }
        units = _units(plan, graph, ["broken", "leaf", "independent"],
                       {"independent"}, {"broken": 7}, 1)
        self.assertEqual({unit["unit"]: unit["status"] for unit in units}, {
            "broken": {"code": "failed", "actual_signature": "0" * 64,
                       "details": "do_compile failed (exit 7)"},
            "independent": {"code": "succeeded", "actual_signature": "3" * 64},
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

            def write_manifest(pn):
                name = manifests / f"manifest-test-arch-{pn}"
                with (manifests / "index-test-arch").open("a", encoding="utf-8") as index:
                    index.write(f"{top / pn}.stamp {name} {top / pn}\n")
                name.with_suffix(".deploy").write_text(f"{image}\n", encoding="utf-8")

            write_manifest("image-a")
            data = {"DEPLOY_DIR": str(deploy), "SSTATE_MANIFESTS": str(manifests),
                    "DEPLOY_DIR_RPM": str(deploy / "rpm")}
            s = SimpleNamespace(
                top=top,
                artifacts=top / "artifacts",
                release="kirkstone",
                tinfoil=lambda **_: nullcontext(SimpleNamespace(
                    config_data=SimpleNamespace(getVar=data.get),
                )),
            )
            plan = {"units": [{"pn": pn, "unit": pn} for pn in ("image-a", "image-b")]}
            graph = {"tids": {pn: (pn, "do_deploy") for pn in ("image-a", "image-b")}}
            self.assertEqual(_artifacts(s, plan, graph, {"image-a", "image-b"}), [{
                "unit": "image-a", "path": "image.bin", "size": 14,
                "sha256": hashlib.sha256(b"deployed bytes").hexdigest(),
            }])
            self.assertEqual((s.artifacts / image.name).read_bytes(), b"deployed bytes")
            self.assertFalse((s.artifacts / "latest.bin").exists())

            write_manifest("image-b")
            with self.assertRaisesRegex(RuntimeError, "ambiguous deployment ownership"):
                _artifacts(s, plan, graph, {"image-a", "image-b"})
