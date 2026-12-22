"""Check published APK v2 metadata and prepare isolated native-client fixtures."""

import base64
import gzip
import hashlib
import io
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib


ARCH = "x86_64"
INDEX = "APKINDEX.tar.gz"
SIGNATURE = ".SIGN.RSA256."
DISPOSABLE = "obsr-e2e-disposable.rsa.pub"
MARKER = "usr/share/obsr/data"
GENERATIONS = {"v1": "1.0-r1", "v2": "2.0-r1", "withdrawn": "2.0-r1"}
FIELD_MAP = {
    "size": "I", "pkgdesc": "T", "url": "U", "license": "L",
    "origin": "o", "maintainer": "m", "builddate": "t", "commit": "c",
    "provider_priority": "k",
}
LIST_MAP = {"depend": "D", "provides": "p", "install_if": "i"}
MAX_MEMBER = 8 * 1024 * 1024  # The synthetic packages are only a few KiB.


class Invalid(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def gzip_members(blob, count):
    require(not blob.startswith(b"ADB"), "not APK v2 (APK v3/ADB)")
    result = []
    for _ in range(count):
        require(blob.startswith(b"\x1f\x8b"), f"expected {count} APK v2 gzip members")
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        body = decoder.decompress(blob, MAX_MEMBER + 1)
        require(decoder.eof and len(body) <= MAX_MEMBER, "truncated or oversized gzip member")
        remaining = decoder.unused_data
        result.append((blob[:len(blob) - len(remaining)], body))
        blob = remaining
    require(not blob, f"expected exactly {count} APK v2 gzip members")
    return result


def parse_tar(body, wanted, *, continuation=False):
    require(len(body) % tarfile.BLOCKSIZE == 0, "truncated APK v2 tar member")
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:") as tar:
        files = {}
        for item in tar:
            require(item.name not in files, f"duplicate tar member {item.name}")
            files[item.name] = (
                tar.extractfile(item).read() if item.name in wanted and item.isfile() else None
            )
        tail = body[tar.offset:]
        if continuation:
            require(not tail, "unexpected tar terminator inside APK v2 stream")
        else:
            require(len(tail) >= 1024 and not any(tail), "invalid APK v2 tar terminator")
        return files


def signed_members(blob, count, key_name):
    members = gzip_members(blob, count)
    signature = members[0][1]
    # The detached signature is exactly one ordinary tar entry, not a PAX
    # override or a link that happens to resolve to an expected name.
    header = tarfile.TarInfo.frombuf(signature[:512], "ascii", "strict")
    require(
        header.name == SIGNATURE + key_name
        and header.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and header.size > 0
        and len(signature) == 512 + (header.size + 511) // 512 * 512,
        f"expected one RSA256 signature for {key_name}",
    )
    return members


def read_pkginfo(body):
    files = parse_tar(body, {".PKGINFO"}, continuation=True)
    require(
        all(not name.removeprefix("./").startswith(".SIGN.") for name in files),
        "extra signature in control",
    )
    text = files.get(".PKGINFO")
    require(text is not None, "missing regular .PKGINFO")
    single, repeated = {}, {}
    for line in text.decode("utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        field, delimiter, value = line.partition(" = ")
        require(delimiter and field, f"invalid .PKGINFO line: {line!r}")
        if field in LIST_MAP:
            repeated.setdefault(field, []).extend(value.split())
        else:
            require(field not in single, f"duplicate .PKGINFO {field}")
            single[field] = value
    return single, repeated


def package(blob, key_name):
    members = signed_members(blob, 3, key_name)
    single, repeated = read_pkginfo(members[1][1])
    require("datahash" in single, "missing .PKGINFO datahash")
    require(
        single["datahash"] == hashlib.sha256(members[2][0]).hexdigest(),
        "datahash does not match the compressed APK v2 data member",
    )
    files = parse_tar(members[2][1], {MARKER})
    require(
        all(not name.removeprefix("./").startswith(".SIGN.") for name in files),
        "extra signature in data",
    )
    return members, single, repeated, files


def index_records(blob, key_name):
    _, body = signed_members(blob, 2, key_name)
    # OBSR, like OBS, ends the index at the next tar header boundary.
    files = parse_tar(body[1], {"APKINDEX"}, continuation=True)
    require(
        set(files) <= {"DESCRIPTION", "APKINDEX"} and files.get("APKINDEX") is not None,
        "unexpected APKINDEX tar members",
    )
    records = {}
    for paragraph in files["APKINDEX"].decode("utf-8").strip().split("\n\n"):
        record = {}
        for line in paragraph.splitlines():
            tag, delimiter, value = line.partition(":")
            require(delimiter and len(tag) == 1 and tag not in record, f"bad index line: {line!r}")
            record[tag] = value
        name = record.get("P")
        require(name and name not in records, f"missing or duplicate APKINDEX package: {name}")
        records[name] = record
    return records


def validate_snapshot(directory, phase, key_name):
    names = {"obsr-data", "obsr-lib"}
    if phase != "withdrawn":
        names.add("obsr-app")
    version = GENERATIONS[phase]
    expected = {f"{name}-{version}.apk": name for name in names}
    digests = {}
    for line in (directory / "expected.tsv").read_text().splitlines():
        digest, filename = line.split("\t")
        require(
            filename in expected and filename not in digests and re.fullmatch("[0-9a-f]{64}", digest),
            f"invalid manifest row: {line!r}",
        )
        digests[filename] = digest
    require(
        digests.keys() == expected.keys() == {p.name for p in directory.glob("*.apk")},
        "downloaded APK filenames differ from the expected generation",
    )
    index = index_records((directory / INDEX).read_bytes(), key_name)
    require(index.keys() == names, f"unexpected indexed package set: {sorted(index)}")
    for filename, name in sorted(expected.items()):
        blob = (directory / filename).read_bytes()
        require(hashlib.sha256(blob).hexdigest() == digests[filename], f"{filename}: wrong SHA-256")
        try:
            members, info, lists, _ = package(blob, key_name)
            arch = "noarch" if name == "obsr-data" else ARCH
            require(
                (info.get("pkgname"), info.get("pkgver"), info.get("arch")) == (name, version, arch),
                "unexpected identity in .PKGINFO",
            )
            # Q1 is the APK v2 index lookup ID, not the authenticated digest.
            control_id = hashlib.sha1(members[1][0], usedforsecurity=False).digest()
            projected = {
                "P": name, "V": version, "A": ARCH, "S": str(len(blob)),
                "C": "Q1" + base64.b64encode(control_id).decode("ascii"),
                **{tag: info[field] for field, tag in FIELD_MAP.items() if field in info},
                **{LIST_MAP[field]: " ".join(values) for field, values in lists.items()},
            }
            if index[name] != projected:
                differences = {
                    tag: (projected.get(tag), index[name].get(tag))
                    for tag in sorted(projected.keys() | index[name].keys())
                    if projected.get(tag) != index[name].get(tag)
                }
                raise Invalid(f"APKINDEX disagrees with .PKGINFO or downloaded bytes: {differences}")
            if name == "obsr-app":
                require(
                    {"obsr-lib", "obsr-data"} <= set(lists.get("depend", [])),
                    "the fixture app does not require the library and split package",
                )
        except (Invalid, tarfile.TarError, zlib.error) as error:
            raise Invalid(f"{filename}: {error}") from error
        print(f"{phase}: {filename} matches signed index fields, control ID, datahash and build SHA-256")


def archive_file(name, payload, *, continuation=False):
    header = tarfile.TarInfo(name)
    header.size = len(payload)
    tar = header.tobuf(format=tarfile.USTAR_FORMAT) + payload + bytes(-len(payload) % 512)
    if not continuation:
        tar += bytes(1024)
    return gzip.compress(tar, mtime=0)


def flipped(blob, offset):
    return blob[:offset] + bytes([blob[offset] ^ 1]) + blob[offset + 1:]


def require_rejection(blob, key_name, expected_diagnostic):
    try:
        package(blob, key_name)
    except Invalid as error:
        if expected_diagnostic in str(error):
            print(f"publication policy rejected {error}")
            return
        raise
    raise Invalid(f"publication policy accepted package despite {expected_diagnostic}")


def index_repo(negative, name, index):
    arch = negative / name / ARCH
    arch.mkdir(parents=True)
    (arch / INDEX).write_bytes(index)
    return arch


def prepare_negative(work, key_name):
    latest, previous = work / "v2", work / "v1"
    negative = work / "negative"
    negative.mkdir()
    filename = "obsr-data-2.0-r1.apk"
    (signature, control, data), _, _, files = package((latest / filename).read_bytes(), key_name)
    marker = files.get(MARKER)
    require(marker == b"2.0\n", "unexpected marker in the APK data mutation source")
    marker_at = data[1].find(marker)
    require(marker_at >= 512, "missing marker bytes in the data member")
    description_at = control[1].index(b"\npkgdesc = ") + len(b"\npkgdesc = ")
    packet = {
        "control": signature[0] + gzip.compress(flipped(control[1], description_at), mtime=0) + data[0],
        "data": signature[0] + control[0] + gzip.compress(flipped(data[1], marker_at), mtime=0),
        "signature": gzip.compress(flipped(signature[1], 512), mtime=0) + control[0] + data[0],
        "unsigned": control[0] + data[0],
        "non-v2": b"ADB." + bytes(512),
    }
    for label, blob in packet.items():
        (negative / f"{label}.apk").write_bytes(blob)
    for label, reason in (("data", "datahash does not match"), ("non-v2", "not APK v2")):
        require_rejection(packet[label], key_name, reason)
    info = parse_tar(control[1], {".PKGINFO"}, continuation=True)[".PKGINFO"]
    missing = b"".join(
        line for line in info.splitlines(keepends=True) if not line.startswith(b"datahash = ")
    )
    require_rejection(
        signature[0] + archive_file(".PKGINFO", missing, continuation=True) + data[0],
        key_name, "missing .PKGINFO datahash",
    )

    index_sig, index_body = signed_members((latest / INDEX).read_bytes(), 2, key_name)
    position = index_body[1].index(b"\nP:obsr-app\n") + len(b"\nP:obsr-")
    index_repo(
        negative, "damaged-index",
        index_sig[0] + gzip.compress(flipped(index_body[1], position), mtime=0),
    )
    index_repo(negative, "unsigned-index", index_body[0])
    old_index = (previous / INDEX).read_bytes()
    for kind in ("mismatched", "missing"):
        destination = index_repo(negative, f"stale-{kind}", old_index)
        for name in ("obsr-lib", "obsr-data"):
            dependency = f"{name}-1.0-r1.apk"
            shutil.copyfile(previous / dependency, destination / dependency)
        if kind == "mismatched":
            shutil.copyfile(latest / "obsr-app-2.0-r1.apk", destination / "obsr-app-1.0-r1.apk")

    def openssl(*args, payload=None):
        return subprocess.run(
            ["openssl", *args], input=payload, capture_output=True, check=True, timeout=20,
        ).stdout

    # Never copy any Worker or project private key. The only key exercised as
    # an alternative signer is generated and discarded inside the private work dir.
    with tempfile.TemporaryDirectory(dir=negative) as tmp:
        private = Path(tmp) / "disposable.pem"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", private)
        (negative / DISPOSABLE).write_bytes(openssl("pkey", "-in", private, "-pubout"))

        def disposable_signature(body):
            signed = openssl("dgst", "-sha256", "-sign", private, payload=body)
            return archive_file(SIGNATURE + DISPOSABLE, signed, continuation=True)

        (negative / "disposable.apk").write_bytes(
            disposable_signature(control[0]) + control[0] + data[0],
        )
        index_repo(negative, "disposable-index", disposable_signature(index_body[0]) + index_body[0])


def main():
    if len(sys.argv) != 4 or sys.argv[2] not in GENERATIONS:
        raise Invalid("usage: verify-apk.py WORK {v1|v2|withdrawn} KEY_FILENAME")
    work, phase, key_name = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    require(
        re.fullmatch(r"[A-Za-z0-9_+:-][A-Za-z0-9_@.+:-]*\.rsa\.pub", key_name),
        "invalid APK key filename",
    )
    validate_snapshot(work / phase, phase, key_name)
    if phase == "v2":
        prepare_negative(work, key_name)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(f"APK fixture signing failed: {error.stderr.decode(errors='replace')}")
    except (OSError, ValueError, tarfile.TarError, zlib.error) as error:
        sys.exit(f"APK fixture verification failed: {error}")
