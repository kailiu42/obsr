# SPDX-License-Identifier: GPL-2.0-only

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runner"))
from main import unique_object
from session import Session, _proxy_ca_bundle, layer_subdir, proxy_settings, relay_address


def request(**fields):
    return {"schema_version": 1, "targets": ["obsr-leaf"], "machine": "qemux86-64",
            "bitbake_commit": "a" * 40, **fields}


class RequestTests(unittest.TestCase):
    def test_invalid_versions_and_duplicate_json(self):
        for version in [0, 2, True, "1", None]:
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "schema"):
                Session("kirkstone", "plan", request(schema_version=version))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            unique_object([("targets", []), ("targets", ["different"])])

    def test_rejects_option_injection_and_escaping_paths(self):
        for target in ["-c", "/some/recipe", "some/../file", "--"]:
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "target"):
                Session("kirkstone", "plan", request(targets=[target]))
        for path in ["../layer", "meta/../layer", "/meta", "meta//subdir", "meta/${LAYERDIR}"]:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "subdir"):
                layer_subdir(path)
        with self.assertRaisesRegex(ValueError, "socket"):
            relay_address("sstate", {"unix": "../../root.sock"})

    def test_rejects_egress_in_offline_modes(self):
        for mode in ("build", "plan"):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "must not"):
                proxy_settings({"proxy": "http://proxy.example:8080"}, mode)
        for proxy in ["http://secret@egress.example:8080", "https://egress.example", None]:
            with self.subTest(proxy=proxy), self.assertRaisesRegex(ValueError, "proxy"):
                proxy_settings({"proxy": proxy}, "fetch")

    def test_rejects_user_assignment_to_managed_override(self):
        for variable in ["BB_NO_NETWORK", "TMPDIR:append", "SRCREV:pn-obsr-leaf"]:
            with self.subTest(variable=variable), self.assertRaisesRegex(ValueError, variable):
                Session("kirkstone", "plan", request(local_conf=f'{variable} = "bad"'))

    def test_proxy_ca_bundle_retains_system_roots_and_separates_pem_entries(self):
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp)
            system = home / "system.pem"
            system.write_bytes(b"system certificate without trailing newline")
            proxy = home / "proxy.pem"
            proxy.write_bytes(b"session certificate")
            with patch("session.SYSTEM_CA", system), patch("session.PROXY_CA", proxy):
                bundle = _proxy_ca_bundle(home)
            self.assertEqual(bundle.read_bytes(), system.read_bytes() + b"\n" + proxy.read_bytes() + b"\n")

    def test_http_premirror_is_only_configured_online_and_keeps_user_mirrors(self):
        fallback = 'PREMIRRORS:append = " http://.*/.* https://mirror.example/PATH "'
        for mode in ("plan", "build", "resolve", "fetch"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                online = mode in ("resolve", "fetch")
                proxy = {"proxy": "http://127.0.0.1:9"} if online else {}
                session = Session("kirkstone", mode, request(local_conf=fallback, **proxy))
                session.conf = Path(temp) / "conf/obsr-managed.conf"
                session.write_configuration()
                managed = session.conf.read_text(encoding="utf-8")
                self.assertEqual('PREMIRRORS:prepend = "http://.*/.* https://HOST/PATH "' in managed,
                                 online)
                self.assertIn(fallback, session.conf.with_name("local.conf").read_text(encoding="utf-8"))

    def test_checks_every_effective_managed_setting(self):
        session = Session("scarthgap", "plan", request())
        data = dict(session.expected)
        data["UNINATIVE_VERSION"] = "5.1"
        data["UNINATIVE_URL"] = data["UNINATIVE_URL"].replace("${UNINATIVE_VERSION}", "5.1")
        data["BB_HASHSERVE"] = f"unix://{session.top}/hashserve.sock"
        data["INHERIT"] = "own-mirrors uninative create-spdx"

        class Datastore:
            getVar = staticmethod(data.get)

        session.validate(Datastore())
        for key in ("BB_NUMBER_THREADS", "DL_DIR", "BB_HASHSERVE", "BB_NO_NETWORK"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                previous = data[key]
                data[key] = "override"
                try:
                    session.validate(Datastore())
                finally:
                    data[key] = previous
