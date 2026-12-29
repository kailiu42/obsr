# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent, synthetic project boot packages; these are not VM images.

Run `python3 fixtures.py generate OUTPUT`, then `python3 fixtures.py verify OUTPUT`.
Manifest schema 1 is indexed by packages[format][variant]. Each entry contains
its relative path, variant, name, version, release, arch, hdrmd5, file
sha256, and kernel_sha256/initrd_sha256 (null for a deliberately absent member).
"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import zlib


NAME = "kernel-obs-build"
KERNEL = ".build.kernel.kvm"
INITRD = ".build.initrd.kvm"
EPOCH = 1704067200
ARCHES = {
    "rpm": ("x86_64", "noarch"),
    "deb": ("amd64", "all"),
    "arch": ("x86_64", "any"),
    "apk": ("x86_64", "noarch"),
}
VERSIONS = {
    "primary": "4.2",
    "alternate": "4.3",
    "missing_kernel": "4.4",
    "missing_initrd": "4.5",
    "wrong_arch": "4.6",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def tool(*args, data=None, env=None):
    return subprocess.run(args, input=data, check=True, stdout=subprocess.PIPE, env=env).stdout


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def metadata_md5(data):
    # The legacy package identity field is not used as a security digest.
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def gz(data):
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as writer:
        writer.write(data)
    return buffer.getvalue()


def variants(fmt):
    return (*VERSIONS, "same_nevra") if fmt == "rpm" else tuple(VERSIONS)


def identity(fmt, variant):
    version = VERSIONS["primary" if variant == "same_nevra" else variant]
    release = "r1" if fmt == "apk" else "1"
    arch = ARCHES[fmt][variant == "wrong_arch"]
    full = f"{version}-{release}"
    filenames = {
        "rpm": f"{NAME}-{full}.{arch}.rpm",
        "deb": f"{NAME}_{full}_{arch}.deb",
        "arch": f"{NAME}-{full}-{arch}.pkg.tar.zst",
        "apk": f"{NAME}-{full}.apk",
    }
    # Keep the RPM basename identical while storing two independent builds.
    filename = filenames[fmt]
    path = f"{variant}/{filename}" if variant == "same_nevra" else filename
    return dict(
        variant=variant, name=NAME, version=version, release=release, arch=arch,
        path=path,
    )


def newc_member(ino, name, data, mode):
    name = name.encode() + b"\0"
    fields = (ino, mode, 0, 0, 1, EPOCH, len(data), 0, 0, 0, 0, len(name), 0)
    header = b"070701" + "".join(f"{field:08x}" for field in fields).encode() + name
    return header + b"\0" * (-len(header) % 4) + data + b"\0" * (-len(data) % 4)


def payloads(fmt, variant):
    marker = f"obsr project boot fixture: {fmt}/{variant}\n".encode()
    files = {}
    if variant != "missing_kernel":
        # Linux x86 boot protocol header; the payload is deliberately not code.
        header = bytearray(5 * 512)
        header[0x1F1] = 4  # setup_sects
        header[0x1FE:0x200] = b"\x55\xaa"
        header[0x202:0x208] = b"HdrS\x0c\x02"
        header[0x211] = 1  # LOADED_HIGH
        header[0x236] = 1  # XLF_KERNEL_64
        files[KERNEL] = bytes(header) + marker
    if variant != "missing_initrd":
        files[INITRD] = (
            newc_member(1, "fixture", marker, stat.S_IFREG | 0o644)
            + newc_member(2, "TRAILER!!!", b"", 0)
        )
    return files


def tar_bytes(files, *, segment=False):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = EPOCH
            archive.addfile(info, io.BytesIO(data))
        end = archive.offset
    # APK v2 control gzip members end at the next header boundary, not with
    # a tar terminator. The data gzip member contains a complete tar archive.
    return buffer.getvalue()[:end if segment else end + 1024]


def ar_member(name, data):
    header = f"{name + '/':16}{EPOCH:<12}{0:<6}{0:<6}{'100644':8}{len(data):<10}`\n"
    return header.encode() + data + (b"\n" if len(data) % 2 else b"")


def build_rpm(entry, files):
    with tempfile.TemporaryDirectory(prefix="obsr-qa-rpm-") as work:
        top = Path(work)
        source = top / "SOURCES"
        source.mkdir()
        declarations, install, members = [], [], []
        for i, (name, data) in enumerate(files.items()):
            src = source / f"payload-{i}"
            src.write_bytes(data)
            os.utime(src, (EPOCH, EPOCH))
            declarations.append(f"Source{i}: {src.name}")
            install.append(f'install -D -m 0644 "%{{SOURCE{i}}}" "%{{buildroot}}/{name}"')
            members.append(f"/{name}")
        spec = top / "fixture.spec"
        spec.write_text(
            "\n".join([
                f"Name: {entry['name']}",
                f"Version: {entry['version']}",
                f"Release: {entry['release']}",
                "Summary: Synthetic OBSR project boot layout fixture",
                "License: GPL-2.0-or-later",
                *(["BuildArch: noarch"] if entry["arch"] == "noarch" else []),
                *declarations,
                "",
                "%description",
                "Synthetic project boot inputs for independent compatibility tests.",
                "",
                "%install",
                *install,
                f'touch -d "@{EPOCH}" "%{{buildroot}}"/.build.*.kvm',
                "",
                "%files",
                *members,
                "",
            ]),
            encoding="utf-8",
        )
        tool(
            "rpmbuild", "-bb", "--target", "x86_64",
            "--define", f"_topdir {top}",
            "--define", "_buildhost obsr-compat-qa.invalid",
            "--define", "_rpmformat 4",
            "--define", "_binary_payload w9.gzdio",
            "--define", "use_source_date_epoch_as_buildtime 1",
            "--define", "build_mtime_policy clamp_to_source_date_epoch",
            "--define", "clamp_mtime_to_source_date_epoch 1",
            "--define", "debug_package %{nil}",
            "--define", "__spec_install_post %{nil}",
            str(spec),
            env=dict(os.environ, HOME=work, LC_ALL="C", TZ="UTC", SOURCE_DATE_EPOCH=str(EPOCH)),
        )
        return (top / "RPMS" / entry["arch"] / Path(entry["path"]).name).read_bytes()


def package(fmt, entry, files):
    version = f"{entry['version']}-{entry['release']}"
    arch = entry["arch"]
    if fmt == "rpm":
        return build_rpm(entry, files), None
    if fmt == "deb":
        control = (
            f"Package: {NAME}\nVersion: {version}\nArchitecture: {arch}\n"
            "Maintainer: OBSR QA <qa@example.invalid>\n"
            "Description: Synthetic project boot inputs\n"
        ).encode()
        control_member = gz(tar_bytes({"control": control}))
        return b"!<arch>\n" + b"".join(
            ar_member(name, data) for name, data in (
                ("debian-binary", b"2.0\n"),
                ("control.tar.gz", control_member),
                ("data.tar.gz", gz(tar_bytes(files))),
            )
        ), metadata_md5(control_member)
    if fmt == "arch":
        info = (
            f"pkgname = {NAME}\npkgbase = {NAME}\npkgver = {version}\narch = {arch}\n"
            "pkgdesc = Synthetic project boot inputs\n"
            f"size = {sum(map(len, files.values()))}\n"
        ).encode()
        blob = tool("zstd", "-q", "-3", "-T1", "-c", data=tar_bytes({".PKGINFO": info, **files}))
        return blob, metadata_md5(info)
    data = gz(tar_bytes(files))
    info = (
        f"pkgname = {NAME}\npkgver = {version}\narch = {arch}\norigin = {NAME}\n"
        "pkgdesc = Synthetic project boot inputs\n"
        f"size = {sum(map(len, files.values()))}\ndatahash = {sha256(data)}\n"
    ).encode()
    return gz(tar_bytes({".PKGINFO": info}, segment=True)) + data, metadata_md5(info)


def rpm_identity(path):
    output = tool(
        "rpm", "-qp", "--queryformat",
        "%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n%{EPOCHNUM}\n"
        "%|SIGMD5?{%{SIGMD5}}:{%{SHA256HEADER}}|",
        str(path),
    ).decode()
    name, version, release, arch, epoch, checksum = output.splitlines()
    require(epoch == "0", "unexpected RPM epoch")
    require(re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{64}", checksum), "invalid RPM header digest")
    return (name, version, release, arch), checksum[:32]


def digests(blob, hdrmd5, files):
    return dict(
        sha256=sha256(blob), hdrmd5=hdrmd5,
        kernel_sha256=sha256(files[KERNEL]) if KERNEL in files else None,
        initrd_sha256=sha256(files[INITRD]) if INITRD in files else None,
    )


def generate(directory):
    directory.mkdir(parents=True, exist_ok=True)
    packages = {}
    for fmt in ARCHES:
        packages[fmt] = {}
        for variant in variants(fmt):
            entry = identity(fmt, variant)
            files = payloads(fmt, variant)
            blob, hdrmd5 = package(fmt, entry, files)
            path = directory / entry["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
            if fmt == "rpm":
                _, hdrmd5 = rpm_identity(path)
            packages[fmt][variant] = dict(entry, **digests(blob, hdrmd5, files))
    (directory / "manifest.json").write_text(
        json.dumps({"schema": 1, "packages": packages}, indent=2) + "\n", encoding="utf-8"
    )


def root_file(files, name, data):
    # Accept the standard optional ./ archive prefix, but no alias or nesting.
    name = name.removeprefix("./")
    require(name and "/" not in name and name not in (".", ".."), f"not a root member: {name!r}")
    require(name not in files, f"duplicate member: {name}")
    require(data, f"empty member: {name}")
    files[name] = data


def read_cpio(body):
    files, pos = {}, 0
    while pos < len(body):
        header = body[pos:pos + 110]
        require(len(header) == 110 and header[:6] == b"070701", "invalid newc header")
        fields = [int(header[i:i + 8], 16) for i in range(6, 110, 8)]
        mode, links, size, namesize = (fields[i] for i in (1, 4, 6, 11))
        name = body[pos + 110:pos + 110 + namesize]
        require(len(name) == namesize and name.endswith(b"\0") and b"\0" not in name[:-1],
                "invalid newc name")
        pos += 110 + namesize
        pos += -pos % 4
        if name == b"TRAILER!!!\0":
            require(size == 0 and pos <= len(body) and not any(body[pos:]), "invalid newc trailer")
            return files
        require(stat.S_ISREG(mode) and links == 1, f"not a standalone regular file: {name!r}")
        require(pos + size <= len(body), "truncated newc payload")
        root_file(files, name[:-1].decode(), body[pos:pos + size])
        pos += size + (-size % 4)
    raise ValueError("missing newc trailer")


def read_tar(body, *, segment=False):
    files, pos = {}, 0
    while pos < len(body):
        header = body[pos:pos + 512]
        if header == bytes(512):
            require(not segment and len(body) - pos >= 1024 and not any(body[pos:]),
                    "invalid tar terminator")
            return files
        info = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        require(info.type in (tarfile.REGTYPE, tarfile.AREGTYPE), f"not a regular file: {info.name}")
        pos += 512
        require(0 < info.size <= len(body) - pos, "empty or truncated tar member")
        root_file(files, info.name, body[pos:pos + info.size])
        pos += info.size + (-info.size % 512)
    require(segment and pos == len(body), "missing tar terminator or truncated padded member")
    return files


def read_ar(blob):
    require(blob.startswith(b"!<arch>\n"), "not a Debian ar archive")
    members, pos = {}, 8
    while pos < len(blob):
        header = blob[pos:pos + 60]
        require(len(header) == 60 and header.endswith(b"`\n"), "invalid ar header")
        name = header[:16].decode().rstrip().removesuffix("/")
        size = int(header[48:58])
        pos += 60
        require(0 <= size <= len(blob) - pos, "truncated ar member")
        root_file(members, name, blob[pos:pos + size])
        pos += size
        if size % 2:
            require(blob[pos:pos + 1] == b"\n", "invalid ar member padding")
            pos += 1
    require(list(members) == ["debian-binary", "control.tar.gz", "data.tar.gz"],
            "unexpected Debian member names/order")
    require(members["debian-binary"] == b"2.0\n", "not Debian archive format 2.0")
    return members


def split_apk(blob):
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    control = decoder.decompress(blob)
    data_member = decoder.unused_data
    require(decoder.eof and data_member, "missing APK v2 gzip member")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data = decoder.decompress(data_member)
    require(decoder.eof and not decoder.unused_data, "invalid APK v2 data member")
    return control, data_member, data


def metadata(body, delimiter):
    fields = {}
    for line in body.decode().splitlines():
        name, value = line.split(delimiter, 1)
        require(name not in fields and value, f"duplicate or empty metadata: {name}")
        fields[name] = value.strip()
    return fields


def read_package(fmt, path, blob):
    if fmt == "rpm":
        nevra, hdrmd5 = rpm_identity(path)
        return nevra, hdrmd5, read_cpio(tool("rpm2cpio", str(path)))
    if fmt == "deb":
        members = read_ar(blob)
        control = read_tar(gzip.decompress(members["control.tar.gz"]))
        require(set(control) == {"control"}, "unexpected Debian control files")
        info = metadata(control["control"], ": ")
        version, release = info["Version"].rsplit("-", 1)
        return (
            (info["Package"], version, release, info["Architecture"]),
            metadata_md5(members["control.tar.gz"]),
            read_tar(gzip.decompress(members["data.tar.gz"])),
        )
    if fmt == "arch":
        files = read_tar(tool("zstd", "-q", "-d", "-c", data=blob))
        pkginfo = files.pop(".PKGINFO")
        info = metadata(pkginfo, " = ")
    else:
        control, compressed_data, data = split_apk(blob)
        control = read_tar(control, segment=True)
        require(set(control) == {".PKGINFO"}, "unexpected APK control files")
        pkginfo = control[".PKGINFO"]
        info = metadata(pkginfo, " = ")
        require(info["datahash"] == sha256(compressed_data), "wrong APK datahash")
        files = read_tar(data)
    version, release = info["pkgver"].rsplit("-", 1)
    return (info["pkgname"], version, release, info["arch"]), metadata_md5(pkginfo), files


def verify(directory):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    require(set(manifest) == {"schema", "packages"} and manifest["schema"] == 1,
            "unsupported manifest schema")
    require(set(manifest["packages"]) == set(ARCHES), "incorrect format matrix")
    for fmt, entries in manifest["packages"].items():
        require(set(entries) == set(variants(fmt)), f"incorrect {fmt} variant matrix")
        for variant, entry in entries.items():
            expected = identity(fmt, variant)
            path = directory / expected["path"]
            try:
                blob = path.read_bytes()
                if variant == "same_nevra":
                    tool("rpm", "--checksig", "--nosignature", str(path))
                nevra, hdrmd5, files = read_package(fmt, path, blob)
                require(nevra == tuple(expected[k] for k in ("name", "version", "release", "arch")),
                        f"wrong package identity: {nevra}")
                wanted = payloads(fmt, variant)
                require(set(files) == set(wanted), f"wrong payload layout: {sorted(files)}")
                require(files == wanted, "unexpected kernel/initrd bytes")
                expected.update(digests(blob, hdrmd5, wanted))
                require(entry == expected, "manifest entry does not match package and fixture inputs")
            except (
                OSError, ValueError, KeyError, subprocess.CalledProcessError,
                tarfile.HeaderError, zlib.error,
            ) as exc:
                raise ValueError(f"{fmt}/{variant} ({path}): {exc}") from exc
        if fmt == "rpm":
            require(entries["same_nevra"]["hdrmd5"] != entries["primary"]["hdrmd5"],
                    "same-NEVRA RPM must have a different hdrmd5")


def main():
    parser = argparse.ArgumentParser(
        description="Generate or verify synthetic native project boot packages.",
        epilog="Requires Python 3.9+, rpmbuild (generate), rpm, rpm2cpio (verify), and zstd.",
    )
    parser.add_argument("action", choices=("generate", "verify"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        (generate if args.action == "generate" else verify)(args.directory.resolve())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    main()
