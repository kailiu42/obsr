#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Render the project certificate RPM probes and check private run evidence."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET


PACKAGE = "obsr-e2e-project-cert"
SPEC = PACKAGE + ".spec"
COLLISION = b"tracked source file"
MARKER = "OBSR_PROJECT_CERT_"
MAX_PEM = 16 * 1024
CASES = {
    # directive, RPC status (None means no request), RPM expectation
    "new": ("# needssslcertforbuild", "OK", "present"),
    "existing": ("Obs: needssslcertforbuild", "OK", "present"),
    "inherited": ("# needssslcertforbuild\r\nObs: needssslcertforbuild", "OK", "present"),
    "global": ("# needssslcertforbuild", "OK", "present"),
    "none": ("", None, "absent"),
    "missing": ("# needssslcertforbuild", "NOT_FOUND", "rejected"),
    "collision": ("# needssslcertforbuild", None, "conflict"),
    "old": ("# needssslcertforbuild", "UNIMPLEMENTED", "rejected"),
    "old-none": ("", None, "absent"),
    "fenced": ("# needssslcertforbuild", "FAILED_PRECONDITION", "rejected"),
}


class EvidenceError(ValueError):
    """A safe-to-report assertion failure, without any captured content."""


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def command(args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, check=False, timeout=15)
    require(result.returncode == 0, f"{Path(args[0]).name} rejected input")
    return result.stdout


def decode_response(raw: bytes) -> bytes:
    # Protobuf bytes field 1, without gRPC framing. Decode the original bytes,
    # not a JSON projection that has already discarded unknown fields.
    require(raw[:1] == b"\x0a", "response does not begin with certificate field 1")
    size = 0
    for index, byte in enumerate(raw[1:4], 1):
        size |= (byte & 0x7F) << (7 * (index - 1))
        if byte < 0x80:
            require(0 < size <= MAX_PEM and (index == 1 or byte),
                    "invalid certificate length")
            require(len(raw) == index + 1 + size, "extra or incomplete response fields")
            return raw[index + 1:]
    raise EvidenceError("invalid certificate length encoding")


def verify_certificate(pem: bytes, trusted_spki: bytes) -> str:
    match = re.fullmatch(
        rb"-----BEGIN CERTIFICATE-----\r?\n"
        rb"([A-Za-z0-9+/=]+(?:\r?\n[A-Za-z0-9+/=]+)*)\r?\n"
        rb"-----END CERTIFICATE-----(?:\r?\n)?",
        pem,
    )
    require(len(pem) <= MAX_PEM and match, "expected one clean certificate PEM")
    der = base64.b64decode(b"".join(match[1].splitlines()), validate=True)
    canonical = command(["openssl", "x509", "-inform", "DER", "-outform", "DER"], der)
    require(der == canonical, "certificate has trailing or noncanonical DER")
    spki_pem = command(["openssl", "x509", "-pubkey", "-noout"], pem)
    spki = command(["openssl", "pkey", "-pubin", "-outform", "DER"], spki_pem)
    require(spki == trusted_spki, "certificate does not match the expected signing key")
    command(["openssl", "rsa", "-pubin", "-noout"], spki_pem)
    description = command(["openssl", "x509", "-noout", "-text"], pem)
    require(re.findall(rb"Signature Algorithm:\s*(\S+)", description)
            == [b"sha256WithRSAEncryption"] * 2, "expected RSA/SHA-256 signature")
    require(re.search(rb"Basic Constraints:[^\n]*\n[ \t]*CA:FALSE\b", description),
            "expected a non-CA certificate")
    require(re.search(rb"X509v3 Key Usage:[^\n]*\n[^\n]*\bDigital Signature\b", description),
            "expected digital signature usage")
    names = command(["openssl", "x509", "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"],
                    pem).splitlines()
    require(len(names) == 2 and names[0].partition(b"=")[2] == names[1].partition(b"=")[2],
            "expected a self-issued certificate")
    with tempfile.TemporaryDirectory() as directory:
        cert = Path(directory) / "cert.pem"
        cert.write_bytes(pem)
        command(["openssl", "verify", "-check_ss_sig", "-trusted", str(cert), str(cert)])
    return digest(pem)


def tlv(tag, data):
    size = len(data)
    if size < 128:
        encoded = bytes([size])
    else:
        length = size.to_bytes((size.bit_length() + 7) // 8, "big")
        encoded = bytes([0x80 | len(length)]) + length
    return bytes([tag]) + encoded + data


def pgp_key(armored):
    require(armored.strip().startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"),
            "expected an armored OpenPGP public key")
    with tempfile.TemporaryDirectory() as home:
        listing = command(["gpg", "--homedir", home, "--batch", "--no-options", "--with-colons",
                           "--with-key-data", "--show-keys"], armored)
    primary = None
    fingerprint = None
    parameters = {}
    in_primary = False
    for line in listing.decode("utf-8").splitlines():
        fields = line.split(":")
        kind = fields[0]
        if kind == "pub":
            require(primary is None, "expected exactly one OpenPGP key")
            primary = fields
            in_primary = True
        elif kind == "sub":
            in_primary = False
        elif in_primary and kind == "fpr":
            fingerprint = fields[9].lower()
        elif in_primary and kind == "pkd":
            parameters[fields[1]] = int(fields[3], 16)
    require(primary and primary[3] in ("1", "3") and primary[1] not in ("r", "e", "d", "i")
            and fingerprint and set(parameters) == {"0", "1"}, "expected an active RSA primary key")
    integers = b"".join(tlv(2, value.to_bytes((value.bit_length() + 8) // 8, "big"))
                        for value in (parameters["0"], parameters["1"]))
    algorithm = bytes.fromhex("300d06092a864886f70d0101010500")
    return fingerprint, tlv(0x30, algorithm + tlv(3, b"\x00" + tlv(0x30, integers)))


def check_attempt(expected: dict, actual: dict) -> None:
    for field in ("job_id", "attempt"):
        wanted, observed = expected.get(field), actual.get(field)
        require(type(wanted) is int and type(observed) is int and wanted > 0
                and wanted == observed, "evidence belongs to a different or invalid job attempt")


def inspect_keys(row, directory, case):
    target, source, owner = row["job"]["target"], row["job"]["source"], row["key_owner"]
    require(source and target and source != target, "source must differ from build target")
    require((case in ("new", "existing") and owner == target)
            or (case == "inherited" and owner and target.startswith(owner + ":"))
            or (case == "global" and owner is None), "invalid expected signing-key owner")
    info = ET.parse(directory / "keyinfo.xml").getroot()
    require(info.tag == "keyinfo" and info.get("project") == owner, "unexpected _keyinfo owner")
    key = info.find("pubkey")
    require(key is not None and key.text, "_keyinfo contains no public key")
    fingerprint, spki = pgp_key((directory / "expected.asc").read_bytes())
    require(pgp_key(key.text.encode()) == (fingerprint, spki)
            and key.get("fingerprint", "").lower() == fingerprint, "_keyinfo key mismatch")
    if owner is not None:
        require(pgp_key((directory / "pubkey.asc").read_bytes()) == (fingerprint, spki),
                "owner _pubkey mismatch")
    if case == "existing":
        require(pgp_key((directory / "before-upgrade.asc").read_bytes()) == (fingerprint, spki),
                "upgrade changed the existing key")
        before = row["before_upgrade"]
        require(before["rpc_status"] == "NOT_FOUND" and before["response_bytes"] == 0,
                "missing pre-backfill observation")
        require(before["build_revision"] != row["revision"], "missing distinct upgrade baseline")
    return spki


def inspect_source(directory, allowed):
    snapshots = [ET.parse(directory / f"{name}.xml").getroot()
                 for name in ("source-before", "source-after")]
    for snapshot in snapshots:
        require(snapshot.tag == "directory" and
                sorted(item.get("name", "") for item in snapshot.findall("entry")) == allowed,
                "unexpected persistent source list")
        require(re.fullmatch("[0-9a-f]{32}", snapshot.get("srcmd5", "")),
                "missing persistent source digest")
    require(snapshots[0].get("srcmd5") == snapshots[1].get("srcmd5"),
            "persistent source revision changed")

    def inventory(snapshot):
        return {entry.get("name"): entry.attrib for entry in snapshot.findall("entry")}

    require(inventory(snapshots[0]) == inventory(snapshots[1]), "persistent entries changed")
    return snapshots[0].get("srcmd5")


def inspect_case(root, case, executor):
    directory = root / case
    row = json.loads((directory / "run.json").read_text())
    _, expected_status, expectation = CASES[case]
    require(row["executor"] == executor, "unexpected worker executor")
    require(re.fullmatch("[0-9a-f]{40}", row["revision"]), "missing build revision")
    job, worker, build = (row[k] for k in ("job", "worker", "result"))
    check_attempt(job, worker)
    check_attempt(job, build)
    require(re.fullmatch("sha256:[0-9a-f]{64}", worker["image_digest"]),
            "missing observed Worker image digest")
    if executor == "native-kvm":
        require(worker["execution_class"] == "KVM" and
                "native-kvm-rpm-v1" in worker["capabilities"], "no native KVM Worker evidence")
    if case in ("old", "old-none"):
        require(re.fullmatch("[0-9a-f]{40}", row["dispatcher_revision"])
                and row["dispatcher_revision"] != row["revision"], "missing old dispatcher revision")
    names = sorted([SPEC, "_projectcert.crt"] if case == "collision" else [SPEC])
    require(job["srcmd5"] == inspect_source(directory, names), "assigned source digest mismatch")
    require(job["verifymd5"] == build["verifymd5"]
            and re.fullmatch("[0-9a-f]{32}", job["verifymd5"]), "verified input digest changed")
    if case == "collision":
        for phase in ("before", "after"):
            require((directory / f"collision-{phase}.crt").read_bytes() == COLLISION,
                    "tracked collision source was overwritten")
    rpc = row["certificate_rpc"]
    require(isinstance(rpc, list) and len(rpc) == int(expected_status is not None),
            "unexpected number of certificate RPCs")
    certificate_hash = None
    if rpc:
        observation = rpc[0]
        check_attempt(job, observation)
        require(observation["status"] == expected_status, "unexpected certificate RPC status")
        response = (directory / "response.pb").read_bytes()
        if expected_status == "OK":
            certificate_hash = verify_certificate(decode_response(response),
                                                  inspect_keys(row, directory, case))
        else:
            require(not response, "error returned a certificate payload")
    else:
        require(not (directory / "response.pb").exists(), "response without a request")
    log = (directory / "build.log").read_bytes()
    markers = [line for line in log.splitlines() if line.startswith(MARKER.encode())]
    rpms = list(directory.glob(f"{PACKAGE}-*.noarch.rpm"))
    require(build["code"] in ("succeeded", "failed"), "unexpected attempt result")
    if expectation in ("present", "absent"):
        expected_marker = (f"{MARKER}SHA256={certificate_hash}" if certificate_hash
                           else f"{MARKER}ABSENT")
        require(markers == [expected_marker.encode()], "RPM did not read the expected certificate")
        require(build["code"] == "succeeded" and build["committed"] is True,
                "RPM build did not succeed and commit")
        require(len(rpms) == 1, "expected one RPM artifact")
        query = command(["rpm", "-qp", "--qf", "%{NAME} %{ARCH}", str(rpms[0])])
        require(query == f"{PACKAGE} noarch".encode(), "unexpected RPM artifact")
    else:
        require(not markers and not rpms and build["code"] == "failed",
                "rejected job produced RPM build evidence")
        require(build["committed"] is (case != "fenced"), "unexpected commit state after rejection")
        reason = {
            "collision": b"source file collides with _projectcert.crt",
            "missing": b"effective project signing key or certificate is missing",
            "old": b"dispatcher does not support project certificates",
        }.get(case)
        if reason:
            require(reason in log, "unexpected build rejection")
    return {"case": case, "revision": row["revision"], "job_id": job["job_id"],
            "attempt": job["attempt"], "executor": executor, "status": expected_status,
            "worker_image": worker["image_digest"], "requests": len(rpc),
            "sha256": certificate_hash, "log_sha256": digest(log), "result": build["code"]}


def render(root):
    fixture = (Path(__file__).resolve().parents[1] / "fixtures/project-cert/fixture.spec").read_text()
    root.mkdir(mode=0o700)
    for case, (directive, _, expectation) in CASES.items():
        directory = root / case
        directory.mkdir()
        # Rejected jobs must never get here; requiring a cert fails closed if they do.
        spec = fixture.replace("@DIRECTIVE@", directive).replace(
            "@EXPECTATION@", "present" if expectation == "rejected" else expectation)
        (directory / SPEC).write_bytes(spec.encode())
        if case == "collision":
            (directory / "_projectcert.crt").write_bytes(COLLISION)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executor", required=True, choices=("obs-build", "native-kvm"))
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--render", type=Path, metavar="NEW_DIRECTORY")
    action.add_argument("--evidence", type=Path, metavar="PRIVATE_DIRECTORY")
    args = parser.parse_args()
    case = "render"
    try:
        if args.render:
            render(args.render)
        else:
            attempts = set()
            for case in CASES:
                summary = inspect_case(args.evidence, case, args.executor)
                identity = (summary["revision"], summary["job_id"], summary["attempt"])
                require(identity not in attempts, "reused job attempt")
                attempts.add(identity)
                print(json.dumps(summary))
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, subprocess.TimeoutExpired) as error:
        # Never print external program output or malformed input fragments.
        detail = str(error) if isinstance(error, EvidenceError) else type(error).__name__
        print(f"{args.executor}/{case}: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
