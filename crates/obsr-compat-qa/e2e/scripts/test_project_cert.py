import base64
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


spec = importlib.util.spec_from_file_location(
    "_project_cert_under_test", Path(__file__).with_name("project-cert.py")
)
assert spec is not None and spec.loader is not None
project_cert = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = project_cert
spec.loader.exec_module(project_cert)


def openssl(*args, data=None):
    return subprocess.check_output(
        ["openssl", *args], input=data, stderr=subprocess.PIPE
    )


def make_certificate(directory, name):
    key_path = directory / f"{name}.key"
    pem = openssl(
        "req",
        "-new",
        "-x509",
        "-newkey", "rsa:2048",
        "-nodes",
        "-sha256",
        "-days", "1",
        "-subj", f"/CN={name}",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature",
        "-keyout", str(key_path),
    )
    public_key = openssl("x509", "-pubkey", "-noout", data=pem)
    spki = openssl("pkey", "-pubin", "-outform", "DER", data=public_key)
    return pem, spki


class CertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            cls.pem, cls.spki = make_certificate(directory, "project")
            cls.other_pem, cls.other_spki = make_certificate(directory, "other")

    def test_returns_sha256_of_raw_pem_for_trusted_key(self):
        self.assertEqual(
            project_cert.verify_certificate(self.pem, self.spki),
            hashlib.sha256(self.pem).hexdigest(),
        )

    def test_rejects_wrong_key(self):
        with self.assertRaises(ValueError):
            project_cert.verify_certificate(self.pem, self.other_spki)

    def test_rejects_multiple_pem_blocks(self):
        with self.assertRaises(ValueError):
            project_cert.verify_certificate(self.pem + self.other_pem, self.spki)

    def test_rejects_data_after_pem_block(self):
        with self.assertRaises(ValueError):
            project_cert.verify_certificate(self.pem + b"trailing data\n", self.spki)

    def test_rejects_data_after_der_certificate_inside_pem(self):
        der = openssl("x509", "-outform", "DER", data=self.pem)
        encoded = base64.b64encode(der + b"\x05\x00")
        wrapped = b"\n".join(
            encoded[offset:offset + 64] for offset in range(0, len(encoded), 64)
        )
        pem = b"-----BEGIN CERTIFICATE-----\n" + wrapped + b"\n-----END CERTIFICATE-----\n"
        with self.assertRaises(ValueError):
            project_cert.verify_certificate(pem, self.spki)


class ResponseTests(unittest.TestCase):
    def test_decodes_field_one_with_multibyte_length(self):
        payload = bytes(range(128))
        self.assertEqual(project_cert.decode_response(b"\x0a\x80\x01" + payload), payload)

    def test_rejects_unexpected_field(self):
        for raw in (b"\x12\x03pem", b"\x12\x01x\x0a\x03pem"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                project_cert.decode_response(raw)

    def test_rejects_truncated_payload(self):
        with self.assertRaises(ValueError):
            project_cert.decode_response(b"\x0a\x04pem")

    def test_rejects_trailing_bytes_and_duplicate_fields(self):
        for suffix in (b"\x00", b"\x12\x01x", b"\x0a\x03pem"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                project_cert.decode_response(b"\x0a\x03pem" + suffix)


class AttemptTests(unittest.TestCase):
    def test_accepts_matching_job_and_attempt(self):
        self.assertIsNone(
            project_cert.check_attempt({"job_id": 42, "attempt": 2}, {"job_id": 42, "attempt": 2})
        )

    def test_rejects_cross_job_and_cross_attempt(self):
        expected = {"job_id": 42, "attempt": 2}
        for actual in ({"job_id": 43, "attempt": 2}, {"job_id": 42, "attempt": 1}):
            with self.subTest(actual=actual), self.assertRaises(ValueError):
                project_cert.check_attempt(expected, actual)

    def test_rejects_matching_invalid_identifiers(self):
        for field in ("job_id", "attempt"):
            for value in (0, -1, "1", 1.0, True):
                invalid = {"job_id": 42, "attempt": 2}
                invalid[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    project_cert.check_attempt(invalid, invalid.copy())

    def test_rejects_identifiers_that_only_compare_equal(self):
        expected = {"job_id": 42, "attempt": 1}
        invalid = {"job_id": 42, "attempt": True}
        for first, second in ((expected, invalid), (invalid, expected)):
            with self.subTest(first=first), self.assertRaises(ValueError):
                project_cert.check_attempt(first, second)


if __name__ == "__main__":
    unittest.main()
