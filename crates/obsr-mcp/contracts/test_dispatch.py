"""Mutation regressions for the MCP adapter inventory gate."""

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
