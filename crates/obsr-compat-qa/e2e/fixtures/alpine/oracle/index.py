"""Compare native APK index records; OBSR trust is enforced by install-v1."""

import base64
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile


apk = runpy.run_path(str(Path(__file__).resolve().parents[3] / "container/verify-apk.py"))
require = apk["require"]
members = apk["gzip_members"]
tar = apk["parse_tar"]
INDEX = "APKINDEX.tar.gz"
NAMES = {"obsr-app", "obsr-data", "obsr-lib"}
VERSION = "1.0-r1"


def signature(body, side):
    header = tarfile.TarInfo.frombuf(body[:tarfile.BLOCKSIZE], "ascii", "strict")
    files = tar(body, {header.name}, continuation=True)
    prefix = ".SIGN.RSA." if side == "upstream" else ".SIGN.RSA256."
    require(len(files) == 1, f"expected exactly one {side} signature")
    name, data = next(iter(files.items()))
    require(name.startswith(prefix) and data, f"unexpected {side} signature member {name!r}")
    return name.removeprefix(prefix), data


def verify_upstream(key, data, signed):
    # OBS chooses RSA/SHA-1 for its APK v2 signatures. Use its public
    # repository key only for the disposable reference. Never use this for
    # OBSR: its authenticated project key and RSA256 are checked by apk.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "signature"
        path.write_bytes(signed)
        subprocess.run(
            ["openssl", "dgst", "-sha1", "-verify", key, "-signature", path],
            input=data, check=True, stdout=subprocess.PIPE,
        )


def records(data):
    result = {}
    for paragraph in data.strip().split("\n\n"):
        record = {}
        for line in paragraph.splitlines():
            tag, separator, value = line.partition(":")
            require(separator and len(tag) == 1 and tag not in record, f"invalid index line {line!r}")
            record[tag] = value
        name = record.get("P")
        require(name in NAMES and name not in result, f"unexpected or duplicate indexed name {name!r}")
        result[name] = record
    require(result.keys() == NAMES, f"incorrect index inventory: {sorted(result)}")
    return result


def compare(side, directory, raw_report):
    index_signature, (body, contents) = members((directory / INDEX).read_bytes(), 2)
    key_name, signed = signature(index_signature[1], side)
    upstream = side == "upstream"
    # OBS's bs_mkapkrepo emits the index tar as a continuation; OBSR emits
    # ordinary tar terminators. Neither changes the list seen by apk.
    files = tar(contents, {"APKINDEX", "DESCRIPTION"}, continuation=upstream)
    require(set(files) <= {"APKINDEX", "DESCRIPTION"} and files.get("APKINDEX") is not None
            and all(data is not None for data in files.values()),
            "unexpected index members")
    raw = files["APKINDEX"].decode("utf-8")
    raw_report.write_text(raw)
    if upstream:
        verify_upstream(directory / key_name, body, signed)
    index = records(raw)
    for name, record in index.items():
        package = (directory / f"{name}-{VERSION}.apk").read_bytes()
        package_signature, (control, info), (data, _) = members(package, 3)
        package_key, package_signed = signature(package_signature[1], side)
        require(package_key == key_name, f"{name}: index and package signing keys differ")
        if upstream:
            verify_upstream(directory / key_name, control, package_signed)
        fields, lists = apk["read_pkginfo"](info)
        require(fields.get("datahash") == hashlib.sha256(data).hexdigest(), f"{name}: wrong datahash")
        arch = "noarch" if name == "obsr-data" else "x86_64"
        require(
            (fields["pkgname"], fields["pkgver"], fields["arch"]) == (name, VERSION, arch),
            f"{name}: unexpected v1 binary identity",
        )
        control_id = base64.b64encode(hashlib.sha1(control, usedforsecurity=False).digest()).decode()
        expected = {
            "P": name, "V": VERSION, "A": "x86_64", "S": str(len(package)), "C": "Q1" + control_id,
            **{tag: fields[field] for field, tag in apk["FIELD_MAP"].items() if field in fields},
            **{apk["LIST_MAP"][field]: " ".join(values) for field, values in lists.items()},
        }
        if record != expected:
            differences = {
                tag: (expected.get(tag), record.get(tag))
                for tag in sorted(record.keys() | expected.keys())
                if record.get(tag) != expected.get(tag)
            }
            raise apk["Invalid"](f"{name}: index disagrees with package: {differences}")
        # Bind volatile fields above before removing their byte-dependent
        # values. Dependencies/provides/install-if are sets for the client.
        for tag in ("C", "S", "t"):
            record.pop(tag, None)
        for tag in ("D", "p", "i"):
            if tag in record:
                record[tag] = sorted(record[tag].split())
    return {"description": files.get("DESCRIPTION", b"").decode("utf-8"), "records": index}


if __name__ == "__main__":
    operation, directory, *rest = sys.argv[1:]
    directory = Path(directory)
    if operation == "key":
        print(signature(members((directory / INDEX).read_bytes(), 2)[0][1], "upstream")[0])
    elif operation in ("upstream", "obsr"):
        print(json.dumps(compare(operation, directory, Path(rest[0])), indent=2, sort_keys=True))
    else:
        raise SystemExit(f"invalid operation: {operation}")
