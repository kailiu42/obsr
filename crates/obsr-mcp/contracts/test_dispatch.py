"""Mutation regressions for the MCP dispatch inventory gate."""

import contextlib
import io
import unittest
from unittest.mock import patch

import verify


class DispatchGateTests(unittest.TestCase):
    def setUp(self):
        self.manifest = verify.HERE / "v1" / "reads.tsv"
        self.registry = verify.API / "mcp/ops.rs"
        self.contract = verify.load(verify.HERE / "v1" / "operations.json")

    def assert_rejected(self, path, content, diagnostic):
        original = verify.read

        def read(source):
            return content if source == path else original(source)

        stderr = io.StringIO()
        with patch.object(verify, "read", side_effect=read), contextlib.redirect_stderr(stderr):
            self.assertFalse(verify.verify_dispatch(self.contract))
        self.assertIn(diagnostic, stderr.getvalue())

    def test_rejects_manifest_adapter_missing_from_registry(self):
        source = verify.read(self.manifest).replace(
            "\t/build/{project}/{repository}/{arch}/{package}/{file}",
            "\t@binaries_download",
            1,
        )
        self.assert_rejected(
            self.manifest, source, "MCP adapters: stale classification: binaries_download"
        )

    def test_rejects_registered_adapter_missing_from_manifest(self):
        source = verify.read(self.registry).replace(
            '("about", Adapter::About),',
            '("about", Adapter::About),\n'
            '    (\n'
            '        "unused",\n'
            '        Adapter::Source(SourceAdapter::Directory),\n'
            '    ),',
            1,
        )
        self.assert_rejected(self.registry, source, "MCP adapters: unclassified: unused")

    def test_live_manifest_matches_dispatch_contract(self):
        self.assertTrue(verify.verify_dispatch(self.contract))

    def test_role_principal_reads_require_openapi_query_keys(self):
        original = verify.read
        lines = original(self.manifest).splitlines()
        for action in ("get_project_role_principals", "get_package_role_principals"):
            with self.subTest(action=action):
                prefix = f"obsr_meta_read\t{action}\t"
                source = "\n".join(
                    line.rsplit("\t", 1)[0] + "\tlimit" if line.startswith(prefix) else line
                    for line in lines
                )
                with (
                    patch.object(verify, "read", side_effect=lambda path: source if path == self.manifest else original(path)),
                    self.assertRaisesRegex(ValueError, rf"{action}.*missing required OpenAPI query keys: kind, q"),
                ):
                    verify.verify_dispatch(self.contract)

    def test_trigger_alias_cannot_drop_trusted_client_handoff(self):
        del self.contract["api"]["POST /trigger/rebuild"]["secret_delivery"]
        with self.assertRaisesRegex(ValueError, "inconsistent handoff across operation aliases"):
            verify.verify_dispatch(self.contract)

    def test_write_manifest_cannot_target_the_public_handoff_endpoint(self):
        manifest = self.manifest.with_name("writes.tsv")
        source = verify.read(manifest).replace(
            "\t/trigger\t", "\t/obsr/v1/handoffs/{id}/credential\t"
        )
        original = verify.read
        with (
            patch.object(verify, "read", side_effect=lambda path: source if path == manifest else original(path)),
            self.assertRaisesRegex(ValueError, "trigger.*invalid write manifest entry"),
        ):
            verify.verify_dispatch(self.contract)
