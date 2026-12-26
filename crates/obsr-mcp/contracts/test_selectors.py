"""Mutation regressions for the source-backed v1 inventory gate."""

import contextlib
import io
import unittest
from unittest.mock import patch

import verify


class SelectorGateTests(unittest.TestCase):
    def setUp(self):
        self.path = verify.HERE / "v1" / "operations.json"
        self.load = verify.load

    def assert_rejected(self, contract, diagnostic):
        def load(path):
            return contract if path == self.path else self.load(path)

        stderr = io.StringIO()
        with patch.object(verify, "load", side_effect=load), contextlib.redirect_stderr(stderr):
            self.assertFalse(verify.verify())
        self.assertIn(diagnostic, stderr.getvalue())

    def test_rejects_missing_api_view_mapping(self):
        for selector in (
            "GET /build/{project}/{repository}/{arch}/{package}/_log view=entry",
            "GET /build/{project}/{repository}/{arch} view=status",
        ):
            with self.subTest(selector=selector):
                contract = self.load(self.path)
                del contract["variants"][selector]
                self.assert_rejected(contract, f"API selectors: unclassified: {selector}")

    def test_rejects_missing_osc_selector_association(self):
        for caller, selector in (
            ("build:log_entry", "GET /build/{project}/{repository}/{arch}/{package}/_log view=entry"),
            ("service:merge_service", "POST /source/{project}/{package} cmd=waitservice"),
        ):
            with self.subTest(caller=caller):
                contract = self.load(self.path)
                key = f"obsr-osc-core/src/remote/{caller}"
                contract["osc"][key]["selectors"].remove(selector)
                self.assert_rejected(contract, f"osc selectors {key}: unclassified: {selector}")

    def test_rejects_missing_web_selector_association(self):
        contract = self.load(self.path)
        caller = 'api/queries/results.ts GET "/ui-api/v1/projects/{project}/results"'
        selector = "GET /ui-api/v1/projects/{project}/results view=summary"
        contract["web_selectors"][caller].remove(selector)
        self.assert_rejected(contract, f"Web selectors {caller}: unclassified: {selector}")

    def test_exposed_diagnostic_requires_admin_tool_and_permission(self):
        route = "GET /admin/debug/v1/daemons"
        for field, value in (
            ("tool", "obsr_instance_read"),
            ("permission", "authenticated_principal"),
        ):
            with self.subTest(field=field):
                contract = self.load(self.path)
                contract["diagnostics"][route][field] = value
                with self.assertRaisesRegex(ValueError, "admin_only tool and instance_admin permission"):
                    verify.verify_dispatch(contract)

    def test_diagnostic_filters_match_manifest(self):
        contract = self.load(self.path)
        contract["diagnostics"]["GET /admin/debug/v1/failures"]["query_keys"].remove("offset")
        with self.assertRaisesRegex(ValueError, "query keys do not match the diagnostics contract"):
            verify.verify_dispatch(contract)

    def test_exposed_dev_diagnostic_requires_dev_gate_and_permission(self):
        route = "GET /admin/debug/v1/dev/pg/activity"
        for field, value in (
            ("tool", "obsr_diag_read"),
            ("permission", "instance_admin"),
            ("permission", "authenticated_principal"),
        ):
            with self.subTest(field=field, value=value):
                contract = self.load(self.path)
                contract["diagnostics"][route][field] = value
                with self.assertRaisesRegex(
                    ValueError,
                    "dev_only tool and instance_admin_dev_grant_and_source_readiness permission",
                ):
                    verify.verify_dispatch(contract)
