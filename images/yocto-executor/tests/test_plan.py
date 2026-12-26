# SPDX-License-Identifier: GPL-2.0-only

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
import plan
from plan import _scheduling_dependencies


class TargetMappingTests(unittest.TestCase):
    def test_sidecar_preserves_the_native_virtual_provider(self):
        config = SimpleNamespace(config_data=SimpleNamespace(getVar=lambda _: None))
        tree = {
            "providermap": {"virtual/kernel": ("linux-custom", "1.0")},
            "pn": {"linux-custom": {"filename": "/meta/linux-custom.bb"}},
        }
        tids = {"/meta/linux-custom.bb:do_build": ("linux-custom",)}
        with patch.object(plan, "_target_parts", return_value=("", "virtual/kernel", "do_build")):
            mappings = plan._target_units(config, ["virtual/kernel"], "do_build", tree, tids, {})
        report = {"schema_version": 1, "units": [{"unit": "linux-custom"}], "skipped_targets": {}}
        with TemporaryDirectory() as temp:
            output = Path(temp)
            with (
                patch.object(plan, "OUTPUT", output),
                patch.object(plan, "snapshot", return_value=(report, {"targets": mappings})),
            ):
                self.assertEqual(plan.run(None), report)
            self.assertEqual(
                json.loads((output / "targets.json").read_text(encoding="utf-8")),
                {"schema_version": 1, "targets": {"virtual/kernel": "linux-custom"}},
            )

    def test_absent_output_directory_does_not_change_the_report(self):
        report = {"schema_version": 1, "units": [], "skipped_targets": {}}
        with TemporaryDirectory() as temp:
            output = Path(temp) / "absent"
            with (
                patch.object(plan, "OUTPUT", output),
                patch.object(plan, "snapshot", return_value=(report, {"targets": {}})),
            ):
                self.assertEqual(plan.run(None), report)
            self.assertFalse(output.exists())


class UnitDependencyTests(unittest.TestCase):
    def setUp(self):
        self.edges = {
            # Kirkstone includes both glib-2.0:do_create_runtime_spdx →
            # shared-mime-info:do_create_spdx and the reverse unit edge
            # shared-mime-info:do_prepare_recipe_sysroot →
            # glib-2.0:do_populate_sysroot.
            "glib-2.0": {"shared-mime-info", "zlib"},
            "shared-mime-info": {"glib-2.0"},
            "zlib": set(),
            "core-image-minimal": {"shared-mime-info"},
        }
        self.owners = {unit: f"/meta/recipes/{unit}.bb" for unit in self.edges}
        self.tree = {
            "pn": {unit: {"filename": fn} for unit, fn in self.owners.items()},
            "depends": {"glib-2.0": ["zlib"], "shared-mime-info": ["virtual/glib"]},
            "providermap": {"virtual/glib": ("glib-2.0", "0:2.72.3-r0")},
        }

    def test_spdx_quotient_cycle_preserves_build_provider_and_external_edges(self):
        projected = _scheduling_dependencies(self.tree, self.owners, self.edges)
        self.assertEqual(projected, {
            "glib-2.0": {"zlib"},
            "shared-mime-info": {"glib-2.0"},
            "zlib": set(),
            "core-image-minimal": {"shared-mime-info"},
        })

    def test_cycle_of_resolved_build_providers_is_not_silently_broken(self):
        self.tree["depends"]["glib-2.0"].append("shared-mime-info")
        with self.assertRaisesRegex(ValueError, r"build-provider cycle: glib-2\.0, shared-mime-info"):
            _scheduling_dependencies(self.tree, self.owners, self.edges)
