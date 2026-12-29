#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise project boot selection through the real osc CLI, without booting a VM."""

import argparse
from collections import deque
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import threading
from urllib.parse import urlencode
from xml.etree import ElementTree as XML


FORMATS = {
    "rpm": ("spec", "pkg.spec", b"Name: pkg\nVersion: 1\nRelease: 1\n"
            b"Summary: Project boot QA\nLicense: MIT\n", "x86_64", "RPM"),
    "deb": ("dsc", "pkg.dsc", b"Format: 3.0 (native)\nSource: pkg\nBinary: pkg\n"
            b"Architecture: any\nVersion: 1.0\nMaintainer: QA <qa@example.invalid>\n"
            b"Build-Depends: debhelper\n", "amd64", "DEBIAN"),
    "arch": ("arch", "PKGBUILD", b"pkgname=pkg\npkgver=1\npkgrel=1\n", "x86_64", "ARCH"),
    "apk": ("apk", "APKBUILD", b"pkgname=pkg\npkgver=1\npkgrel=1\n", "x86_64", "ALPINE"),
}
VARIANTS = ("primary", "alternate", "missing_kernel", "missing_initrd", "wrong_arch")
SELECTED = "selected native KVM boot inputs:"
REPOSITORY = "QA-Boot/native"
RESERVED = b"This directory is not a build root.\n"
DIGEST = re.compile(r"[0-9a-f]{64}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def cpio(filename, data):
    archive = bytearray()
    for ino, (name, body) in enumerate(((filename, data), ("TRAILER!!!", b"")), 1):
        name = name.encode("ascii") + b"\0"
        fields = (ino, 0o100644, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name), 0)
        archive.extend(("070701" + "".join(f"{word:08x}" for word in fields)).encode("ascii"))
        archive.extend(name)
        archive.extend(b"\0" * (-len(archive) % 4))
        archive.extend(body)
        archive.extend(b"\0" * (-len(archive) % 4))
    return bytes(archive)


def responses(kind, format_info, packages, *, download=True, data=None):
    config_type, _, recipe, _, _ = format_info
    config = f"Type: {config_type}\n" + ("Repotype: apk\n" if kind == "apk" else "")
    info = XML.Element("buildinfo", project="QA", repository="standard", package="pkg")
    XML.SubElement(info, "arch").text = "x86_64"
    for package, vm in packages:
        project, repository = REPOSITORY.split("/")
        attrs = {"project": project, "repository": repository}
        for key in ("name", "version", "release", "arch", "hdrmd5"):
            if package[key] is not None:
                attrs[key] = package[key]
        if vm:
            attrs["vminstall"] = "1"
        XML.SubElement(info, "bdep", attrs)
    steps = [
        ("GET", "/build/QA/standard/_buildconfig", b"", config.encode()),
        ("GET", "/obsr/v1/projects/QA/packages/pkg/build-isolation", b"",
         b'{"isolation_policy":"vm"}'),
        ("POST", "/build/QA/standard/x86_64/pkg/_buildinfo", recipe, XML.tostring(info)),
    ]
    if download:
        (package, _), = packages
        path = f"/build/{REPOSITORY}/x86_64/_repository"
        body = package["data"] if data is None else data
        if kind == "rpm":
            path += "/" + package["name"]
        else:
            path += "?" + urlencode({"view": "cpio", "binary": package["name"]})
            body = cpio(package["filename"], body)
        steps.append(("GET", path, b"", body))
    return steps


@contextmanager
def loopback():
    pending = deque()
    unexpected = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send_error(self, code, message=None, explain=None):
            unexpected.append(f"{self.requestline}: HTTP {code} {message or ''}")
            super().send_error(code, message, explain)

        def respond(self):
            self.connection.settimeout(5)
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            request = (self.command, self.path, body)
            if not pending or request != pending[0][:3]:
                self.send_error(400, "unexpected method, path or body")
                return
            _, _, _, payload = pending.popleft()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = respond

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", pending, unexpected
        finally:
            server.shutdown()
            thread.join()


def setup(work, url, format_info):
    _, recipe_name, recipe, _, _ = format_info
    (work / recipe_name).write_bytes(recipe)
    (work / "oscrc").write_text(
        "[general]\n"
        f"apiurl={url}\npackagecachedir=cache\nbuild-root=unexpected-root\n"
        f"[{url}]\nallow_http=1\noidc_token_store=file\n",
        encoding="utf-8",
    )
    store = work / ".osc"
    (store / "sources").mkdir(parents=True)
    for file, value in {"_project": "QA", "_package": "pkg", "_apiurl": url,
                        "_osclib_version": "2.0"}.items():
        (store / file).write_text(value + "\n", encoding="utf-8")
    root = work / "reserved-root"
    root.mkdir(mode=0o700)
    (root / "keep").write_bytes(RESERVED)
    # The reserved root prevents the normal launch (including absolute-path
    # QEMU). Catch unexpected PATH-based launchers as well.
    guards = work / "launch-guards"
    guards.mkdir(mode=0o700)
    for name in ("qemu-system-x86_64", "podman", "docker"):
        guard = guards / name
        guard.write_text(
            '#!/bin/sh\nprintf "%s\\n" "${0##*/}" >> "${0%/*}/launched"\nexit 97\n',
            encoding="utf-8",
        )
        guard.chmod(0o700)


def run(osc, work, server, steps, *, unsigned_rpm, offline=False):
    _, pending, unexpected = server
    pending.extend(steps)
    args = [osc, "build", "--backend", "kvm", "--root", "reserved-root", "standard", "x86_64"]
    if unsigned_rpm:
        args.append("--no-verify")
    if offline:
        args.append("--offline")
    # The launcher inherits only stdio and an isolated home/config; no proxy,
    # host credential store, or OSC settings can route it away from loopback.
    result = subprocess.run(
        args, cwd=work, close_fds=True, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=30,
        env={"PATH": f"{work / 'launch-guards'}:/usr/bin:/bin", "LC_ALL": "C", "HOME": str(work),
             "OSC_CONFIG": str(work / "oscrc"), "XDG_STATE_HOME": str(work / "state"),
             "OSC_ACCESS_TOKEN": "project-boot-qa"},
    )
    detail = f"exit={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    require(not unexpected and not pending,
            f"unexpected requests: {unexpected}; missing: "
            f"{[(method, path) for method, path, _, _ in pending]}\n{detail}")
    require(result.returncode > 0, f"expected a clean pre-launch failure\n{detail}")
    root = work / "reserved-root"
    require(list(root.iterdir()) == [root / "keep"] and (root / "keep").read_bytes() == RESERVED
            and not (work / "unexpected-root").exists(), f"a build root was changed\n{detail}")
    require(not (work / "launch-guards/launched").exists(), f"unexpected launcher ran\n{detail}")
    require(not any(work.rglob(".obsr-local-v1")) and not any(work.rglob("_obsr_native_root_v1"))
            and "Published artifacts:" not in result.stdout, f"unexpected build result\n{detail}")
    return result.stderr


def reject(stderr, *fragments):
    require(SELECTED not in stderr and all(fragment in stderr for fragment in fragments),
            f"expected rejection {fragments!r} before selecting boot inputs\n{stderr}")


def selection(stderr, format_info, package):
    lines = [line for line in stderr.splitlines() if line.startswith(SELECTED)]
    require(len(lines) == 1, f"expected exactly one project boot selection\n{stderr}")
    fields = dict(field.split("=", 1) for field in lines[0][len(SELECTED):].split())
    expected = {"source": "project", "repository": REPOSITORY,
                "format": f"RECIPE_FORMAT_{format_info[4]}", "object": package["sha256"],
                "kernel": package["kernel_sha256"]}
    require(all(fields.get(key) == value for key, value in expected.items()),
            f"selected the wrong boot inputs; expected {expected}\n{stderr}")
    for key in ("final_initrd", "agent", "profile", "composition"):
        require(DIGEST.fullmatch(fields.get(key, "")), f"missing/invalid {key}\n{stderr}")
    require(fields["final_initrd"] != package["initrd_sha256"],
            f"the reported initrd is the raw input, not the composed initrd\n{stderr}")
    # A capable host stops at the reserved root. A host without QEMU/KVM/vsock
    # can stop earlier, but must already have reported the verified selection.
    require(any(text in stderr for text in (
        "refusing nonempty unregistered build root",
        "native QEMU executable",
        "KVM device ",
        "unprivileged KVM host access check",
        "AF_VSOCK",
    )), f"unexpected error after selecting boot inputs\n{stderr}")
    return fields


def changed(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


def exercise(osc, base, kind, packages):
    fmt = FORMATS[kind]
    primary, alternate, missing_kernel, missing_initrd, wrong_arch = (
        packages[variant] for variant in VARIANTS
    )

    def build(work, server, steps, *, offline=False):
        return run(osc, work, server, steps, unsigned_rpm=kind == "rpm", offline=offline)

    @contextmanager
    def case(name):
        work = base / name
        work.mkdir()
        with loopback() as server:
            setup(work, server[0], fmt)
            try:
                yield work, server
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                raise ValueError(f"{kind}/{name}: {error}") from error

    if kind == "rpm":
        replacement = packages["same_nevra"]
        require(all(replacement[key] == primary[key] for key in
                    ("name", "version", "release", "arch", "filename"))
                and replacement["hdrmd5"] != primary["hdrmd5"],
                "replacement RPM must keep the same identity and filename but change hdrmd5")
        with case("same-nevra") as (work, server):
            # The Rust CLI must accept these exact bytes when buildinfo pins
            # their own digest; a corrupt RPM cannot satisfy this control.
            selection(build(work, server, responses(kind, fmt, [(replacement, True)])),
                      fmt, replacement)

    selected = []
    for name, package in (("primary", primary), ("alternate", alternate)):
        with case(name) as (work, server):
            stderr = build(work, server, responses(kind, fmt, [(package, True)]))
            boot = selection(stderr, fmt, package)
            selected.append(boot)
            if name != "primary":
                continue
            if kind == "rpm":
                # Unsigned RPMs cannot establish an offline lock, even when
                # their online buildinfo pin and internal checksums are valid.
                reject(build(work, server, [], offline=True), "--offline", "no trusted native lock")
                (cached,) = work.joinpath("cache").rglob(package["filename"])
                contents = cached.read_bytes()
                require(sha256(contents) == package["sha256"], "cache does not hold the original RPM")
                cached.write_bytes(replacement["data"])
                # Keep public buildinfo unchanged. The server requires a
                # re-fetch, and even the internally valid response must fail
                # against the original pin before selection or launch.
                stderr = build(work, server, responses(
                    kind, fmt, [(package, True)], data=replacement["data"]))
                reject(stderr, package["name"], "hdrmd5 mismatch")
                continue
            offline = selection(build(work, server, [], offline=True), fmt, package)
            require(offline == boot, "offline changed the verified composition")
            # The transfer cache can contain a separate copy with the same
            # name; the trusted native lock reads from the native object store.
            (cached,) = (work / "cache").rglob(f"native-objects/*/sha256/{package['sha256']}")
            contents = cached.read_bytes()
            require(sha256(contents) == package["sha256"], "cache does not hold the frozen object")
            cached.write_bytes(changed(contents, 0))
            reject(build(work, server, [], offline=True),
                   "--offline", package["filename"], "SHA-256 mismatch")
    require(all(selected[0][key] != selected[1][key] for key in
                ("object", "kernel", "final_initrd", "composition")),
            f"{kind}: project object rotation did not change the boot composition")

    for name, deps, download, expected in (
        ("ordinary", [(primary, False)], True, "VMinstall: kernel-obs-build"),
        ("missing-kernel", [(missing_kernel, True)], True, "nonempty kernel and matching initrd"),
        ("missing-initrd", [(missing_initrd, True)], True, "nonempty kernel and matching initrd"),
        ("two-objects", [(primary, True), (alternate, True)], False,
         "duplicate native dependency kernel-obs-build"),
        ("wrong-arch", [(wrong_arch, True)], True, f"native architecture {fmt[3]}"),
    ):
        with case(name) as (work, server):
            reject(build(work, server, responses(kind, fmt, deps, download=download)), expected)
            reject(build(work, server, [], offline=True), "--offline", "no trusted native lock")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("osc", type=Path, help="path to the built Rust osc binary")
    parser.add_argument("fixture_dir", type=Path, help="directory generated by fixtures.py")
    args = parser.parse_args()
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        parser.error("this fixture matrix requires Linux x86_64")
    try:
        osc = args.osc.resolve(strict=True)
        manifest = json.loads((args.fixture_dir / "manifest.json").read_bytes())
        require(manifest["schema"] == 1, "unsupported fixture manifest schema")
        with tempfile.TemporaryDirectory(prefix="obsr-project-boot-cli-") as tmp:
            for kind in FORMATS:
                packages = manifest["packages"][kind]
                variants = (*VARIANTS, "same_nevra") if kind == "rpm" else VARIANTS
                for variant in variants:
                    package = packages[variant]
                    path = args.fixture_dir / package["path"]
                    package["data"] = path.read_bytes()
                    package["filename"] = path.name
                    require(sha256(package["data"]) == package["sha256"],
                            f"{kind}/{variant}: fixture SHA-256 does not match manifest")
                base = Path(tmp) / kind
                base.mkdir()
                exercise(osc, base, kind, packages)
                print(f"{kind}: project boot selection and rejections passed", flush=True)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(1, f"project boot CLI contract: {error}\n")


if __name__ == "__main__":
    main()
