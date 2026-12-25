# SPDX-License-Identifier: GPL-2.0-only

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from plan import _scheduling_dependencies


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
