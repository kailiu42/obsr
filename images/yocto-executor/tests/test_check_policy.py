# SPDX-License-Identifier: GPL-2.0-only

from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from adapters.check_policy import _declares_artifact_directory


class CheckOutputDeclarations(unittest.TestCase):
    def _declares_output(self, flags):
        variables = {
            "TOPDIR": "/build",
            "D": "/build/tmp/work/widget/image",
            "DEPLOY_DIR": "/build/tmp/deploy",
            "DEPLOY_DIR_IMAGE": "/custom/images",
        }
        data = SimpleNamespace(getVar=variables.get,
                               getVarFlag=lambda function, flag: flags.get((function, flag)))
        return _declares_artifact_directory(data, "do_check")

    def test_artifact_directories_count_even_when_not_the_cwd(self):
        self.assertTrue(self._declares_output({
            ("do_check", "dirs"): "/custom/images/subdir /build/tmp/work/widget/build",
        }))

    def test_cleaned_install_directory_in_a_hook_counts_as_output(self):
        self.assertTrue(self._declares_output({
            ("do_check", "postfuncs"): "install_result",
            ("install_result", "cleandirs"): "tmp/work/widget/image",
        }))

    def test_ordinary_cwd_and_scratch_directories_are_skippable(self):
        self.assertFalse(self._declares_output({
            ("do_check", "dirs"): "/build/tmp/work/widget/build",
            ("do_check", "cleandirs"): "tmp/deploy-tests tmp/deploy/../test-scratch",
        }))
