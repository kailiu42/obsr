#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Fetch the pinned inputs and assemble the native runner in a separate container."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

import overlay


BUNDLE = Path(__file__).resolve().parent
CACHE = Path("/runner-inputs")
RPM_ORIGIN = "https://download.opensuse.org/distribution/leap/15.6/repo/oss"
SOURCE_ORIGIN = "https://download.opensuse.org/source/distribution/leap/15.6/repo/oss/src"
MACHINES = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}
TOOLS = ("usr/bin/rpm", "usr/bin/rpmdb", "usr/bin/chroot")
HELPERS = {"modprobe": ("usr/sbin/modprobe", "sbin/modprobe"),
           "mkfs.ext4": ("usr/sbin/mkfs.ext4", "sbin/mkfs.ext4")}
RPM_FIELDS = ("name", "epoch", "version", "release", "arch")
LIB_DIRS = ("lib64", "usr/lib64", "lib", "usr/lib")
PACKAGE = "obsr-guest-agent"


def run(*args, capture=False, **kwargs):
    return subprocess.run(args, check=True, text=True,
                          stdout=subprocess.PIPE if capture else sys.stderr,
                          **kwargs).stdout


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate lock field")
    return value


def load_lock(path, arch):
    lock = json.loads(path.read_bytes(), object_pairs_hook=unique_object)
    if (not isinstance(lock, dict) or set(lock) != {"architecture", "id", "bootstrap_id", "packages"}
            or lock["architecture"] != arch or arch not in MACHINES):
        raise ValueError("invalid lock schema or architecture")
    for key in ("id", "bootstrap_id"):
        if not isinstance(lock[key], str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,255}", lock[key]):
            raise ValueError(f"invalid {key} in lock")
    packages = lock["packages"]
    if not isinstance(packages, list) or not packages:
        raise ValueError("empty RPM lock")
    names = set()
    for item in packages:
        if (not isinstance(item, dict)
                or set(item) != {*RPM_FIELDS, "sha256", "url"}
                or not all(isinstance(value, str) and value for value in item.values())
                or item["name"] in names
                or item["arch"] not in {arch, "noarch"}
                or not re.fullmatch(r"[0-9]+", item["epoch"])
                or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
            raise ValueError(f"invalid or duplicate RPM lock entry: {item}")
        for field in ("name", "version", "release"):
            if not re.fullmatch(r"[A-Za-z0-9_+~.^-]+", item[field]):
                raise ValueError(f"invalid RPM {field}: {item[field]}")
        expected = f"{item['name']}-{item['version']}-{item['release']}.{item['arch']}.rpm"
        if item["url"] != f"{RPM_ORIGIN}/{item['arch']}/{expected}":
            raise ValueError(f"unexpected RPM source: {item['url']}")
        names.add(item["name"])
    return lock


def rpm_path(item):
    return CACHE / f"{item['name']}.rpm"


def verify_rpm(item, db):
    path = rpm_path(item)
    if sha256(path) != item["sha256"]:
        raise ValueError(f"RPM digest mismatch: {item['name']}")
    status = run("rpmkeys", "--dbpath", db, "--checksig", "--verbose", path, capture=True)
    if not re.search(r"^\s+.*Signature.*: OK$", status, re.M):
        raise ValueError(f"RPM has no verified signature: {item['name']}")
    tags = "%{NAME}\n%{EPOCHNUM}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n%{LICENSE}\n%{SOURCERPM}\n"
    values = run("rpm", "--dbpath", db, "-qp", "--qf", tags, path, capture=True).splitlines()
    if values[:5] != [item[field] for field in RPM_FIELDS]:
        raise ValueError(f"RPM NEVRA does not match lock: {item['name']}")
    license_id, source_rpm = values[5:]
    if (not license_id or license_id == "(none)"
            or not re.fullmatch(r"[A-Za-z0-9_+.~^-]+\.src\.rpm", source_rpm)):
        raise ValueError(f"missing license or source RPM: {item['name']}")
    return license_id, source_rpm


def keyring(directory):
    directory.mkdir(parents=True)
    keys = sorted((BUNDLE / "locks").glob("*.asc"))
    if not keys:
        raise ValueError("no pinned openSUSE signing key")
    run("rpmkeys", "--dbpath", directory, "--import", *keys)
    return directory


def fetch(lock):
    CACHE.mkdir()
    db = keyring(CACHE / "keys")
    for item in lock["packages"]:
        run("curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
            "--proto-redir", "=https", "--output", rpm_path(item), item["url"])
        verify_rpm(item, db)


def elf(path, arch):
    info = run("readelf", "-hldW", path, capture=True)
    if not all(re.search(pattern, info, re.M) for pattern in (
            r"^\s*Class:\s+ELF64$", r"^\s*Data:.*little endian$",
            rf"^\s*Machine:\s+{re.escape(MACHINES[arch])}$", r"^\s+LOAD\s")):
        raise ValueError(f"expected a loadable {arch} ELF64: {path}")
    if re.search(r"\((?:RPATH|RUNPATH)\)", info):
        raise ValueError(f"non-default ELF library search path: {path}")
    interpreter = re.search(r"Requesting program interpreter: (/[^]]+)]", info)
    deps = re.findall(r"\(NEEDED\)\s+Shared library: \[([^]/]+)]", info)
    if len(deps) != len(re.findall(r"\(NEEDED\)", info)):
        raise ValueError(f"invalid ELF dependency name: {path}")
    return interpreter[1] if interpreter else None, deps


def safe_name(name):
    name = name.lstrip("/")
    if not name or any(part in {"", ".", ".."} for part in name.split("/")):
        raise ValueError(f"invalid RPM payload path: {name}")
    return name


class ToolRoot:
    def __init__(self, install, root, files, arch):
        self.install = install
        self.root = root
        self.files = files
        self.arch = arch
        self.checked = set()
        self.used = set()

    def locate(self, names):
        names = tuple(names)
        for name in names:
            try:
                overlay.resolve(self.install, name)
            except ValueError as error:
                if isinstance(error.__cause__, FileNotFoundError):
                    continue
                raise
            return name
        raise ValueError(f"missing locked runtime file: {' or '.join(names)}")

    def copy(self, name):
        name = safe_name(name)
        links = []
        resolved = overlay.resolve(self.install, name, links)
        for link in links:
            rel = link.relative_to(self.install)
            dest = self.root / rel
            if not dest.is_symlink():
                dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                dest.symlink_to(link.readlink())
                target = overlay.resolve(self.install, rel.as_posix())
                if target.is_dir():
                    (self.root / target.relative_to(self.install)).mkdir(
                        mode=0o755, parents=True, exist_ok=True)
            self.used.update(self.files[rel.as_posix()])
        rel = resolved.relative_to(self.install).as_posix()
        dest = self.root / rel
        if not resolved.is_file() or rel not in self.files:
            raise ValueError(f"runtime file is not owned by a locked RPM: {rel}")
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        if not dest.exists():
            shutil.copyfile(resolved, dest)
            dest.chmod(0o755 if resolved.stat().st_mode & 0o111 else 0o644)
        self.used.update(self.files[rel])
        return resolved

    def binary(self, name, executable=False):
        path = self.copy(name)
        if executable and not path.stat().st_mode & 0o111:
            raise ValueError(f"runtime tool is not executable: {name}")
        if path not in self.checked:
            self.checked.add(path)
            loader, deps = elf(path, self.arch)
            if loader:
                self.binary(loader)
            for needed in deps:
                self.binary(self.locate(f"{directory}/{needed}" for directory in LIB_DIRS))
        return path

    def configure_rpm(self):
        for name in ("usr/lib/rpm/macros", "usr/lib/rpm/rpmrc", "usr/lib/rpm/suse/macros"):
            self.copy(name)
        popt = sorted(name for name in self.files if name.startswith("usr/lib/rpm/rpmpopt-"))
        if not popt:
            raise ValueError("missing locked RPM rpmpopt-* configuration")
        for name in sorted(self.files):
            if (name in popt or name == "usr/lib/rpm/rpmpopt"
                    or re.fullmatch(r"usr/lib/rpm/macros\.d/[^/]+", name)
                    or re.fullmatch(rf"usr/lib/rpm/platform/(?:{self.arch}|noarch)-[^/]+/macros", name)
                    or name in {"etc/rpm/macros", "etc/popt"}):
                if not (self.install / name).is_dir():
                    self.copy(name)


def install_rpms(lock, install):
    db = keyring(install / "var/lib/rpm")
    files, packages, sources = {}, {}, {}
    for item in lock["packages"]:
        path = rpm_path(item)
        license_id, source = verify_rpm(item, db)
        package = item["name"]
        packages[package] = {**item, "license": license_id, "source_rpm": source}
        sources[package] = {"name": source, "url": f"{SOURCE_ORIGIN}/{source}"}
        rows = run("rpm", "--dbpath", db, "-qp", "--qf", "[%{FILEFLAGS:fflags}\t%{FILENAMES}\n]",
                   path, capture=True)
        for row in rows.splitlines():
            flags, name = row.split("\t", 1)
            name = safe_name(name)
            if "g" not in flags:
                files.setdefault(name, set()).add(package)
    run("rpm", "--root", install, "--dbpath", "/var/lib/rpm", "--install", "--nodeps",
        "--noscripts", "--notriggers", "--noplugins",
        *(rpm_path(item) for item in lock["packages"]))
    return files, packages, sources


def smoke(root, helpers, scratch):
    probe = scratch / "probe"
    shutil.copytree(root, probe, symlinks=True)
    (probe / "obsr").mkdir()
    for name, path in helpers.items():
        shutil.copyfile(path, probe / "obsr" / name)
        (probe / "obsr" / name).chmod(0o755)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/", "LC_ALL": "C"}
    for args in [
        ("/usr/bin/rpm", "--initdb"),
        ("/usr/bin/rpm", "-qa"),
        ("/usr/bin/chroot", "--version"),
        ("/obsr/modprobe", "--version"),
        ("/obsr/mkfs.ext4", "-V"),
    ]:
        run("chroot", probe, *args, env=env)


def cargo_notices(target, notices):
    tree = run("cargo", "tree", "--frozen", "--target", target, "-p", PACKAGE,
               "--edges", "normal,build", "--prefix", "none", "--format", "{p}", capture=True)
    entries = {tuple(line.split()[:2]) for line in tree.splitlines()}
    metadata = json.loads(run("cargo", "metadata", "--frozen", "--format-version", "1",
                              "--filter-platform", target, capture=True))
    licenses = []
    for pkg in metadata["packages"]:
        name, version = pkg["name"], pkg["version"]
        if (name, f"v{version}") not in entries or pkg["source"] is None:
            continue
        if pkg["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError(f"no source reference rule for {pkg['source']}")
        if not pkg["license"] and not pkg["license_file"]:
            raise ValueError(f"missing Cargo license: {name} {version}")
        source = Path(pkg["manifest_path"]).parent
        paths = {path for path in source.iterdir() if path.is_file()
                 and re.match(r"(?:licen[sc]e|copying|notice)(?:[._-]|$)", path.name, re.I)}
        if pkg["license_file"]:
            paths.add(source / pkg["license_file"])
        directory = notices / "cargo" / f"{name}-{version}"
        if paths:
            directory.mkdir(parents=True)
        for path in sorted(paths):
            shutil.copyfile(path, directory / path.name)
        licenses.append({"name": name, "version": version,
                         "license": pkg["license"] or pkg["license_file"],
                         "url": f"https://static.crates.io/crates/{name}/{name}-{version}.crate"})
    return sorted(licenses, key=lambda item: (item["name"], item["version"]))


def write_notices(out, tools, packages, sources, target):
    notices = out / "licenses"
    notices.mkdir()
    shutil.copyfile("LICENSE", notices / "OBSR.txt")
    rust = run("rustc", "-vV", capture=True)
    release = re.search(r"^release: (.+)$", rust, re.M)[1]
    commit = re.search(r"^commit-hash: ([0-9a-f]{40})$", rust, re.M)[1]
    docs = Path(run("rustc", "--print", "sysroot", capture=True).strip()) / "share/doc/rust"
    shutil.copytree(docs / "licenses", notices / "rust")
    shutil.copyfile(docs / "COPYRIGHT-library.html", notices / "rust" / "COPYRIGHT-library.html")
    cargo = cargo_notices(target, notices)
    rpm = []
    rpm_sources = {}
    for name in sorted(tools.used):
        rpm.append(packages[name])
        rpm_sources[name] = sources[name]
    # Split libraries can share license files with sibling RPMs.
    source_names = {package["source_rpm"] for package in rpm}
    for name, owners in sorted(tools.files.items()):
        if not (name.startswith("usr/share/licenses/") or
                re.match(r"usr/share/doc/packages/[^/]+/(?:COPYING|LICENSE|NOTICE)", name)):
            continue
        for owner in sorted(owners):
            if packages[owner]["source_rpm"] not in source_names:
                continue
            src = overlay.resolve(tools.install, name)
            if src.is_file():
                dest = notices / "rpm" / owner / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dest)
    (out / "packages.json").write_bytes(canonical({"architecture": tools.arch, "packages": rpm}))
    revision = os.environ["RUNNER_REVISION"]
    (out / "sources.json").write_bytes(canonical({
        "obsr": {"revision": revision, "url": f"https://github.com/kailiu42/obsr/tree/{revision}"},
        "rust": {"version": release, "revision": commit, "target": target,
                 "url": f"https://static.rust-lang.org/dist/rustc-{release}-src.tar.xz",
                 "musl_build_recipe": f"https://github.com/rust-lang/rust/tree/{commit}/src/ci/docker"},
        "cargo": cargo, "rpm": rpm_sources,
    }))
    lines = ["OBSR native runner — GPL-2.0-or-later",
             f"OBSR source revision: {revision}",
             f"Rust {release}, target {target}: see licenses/rust/COPYRIGHT-library.html.",
             "The Rust distribution includes the static musl runtime; see sources.json for its build inputs.",
             "Corresponding source locations: sources.json. License texts: licenses/.", "", "Leap RPMs:"]
    lines.extend(f"  {p['name']} {p['version']}-{p['release']}: {p['license']}" for p in rpm)
    lines.append("\nCargo dependencies:")
    lines.extend(f"  {p['name']} {p['version']}: {p['license']}" for p in cargo)
    (out / "NOTICE").write_text("\n".join(lines) + "\n", encoding="utf-8")


def assemble(lock, scratch):
    arch = lock["architecture"]
    target = f"{arch}-unknown-linux-musl"
    run("cargo", "build", "--frozen", "--release", "-p", PACKAGE, "--target", target,
        env={**os.environ, f"CARGO_TARGET_{target.upper().replace('-', '_')}_RUSTFLAGS":
             "-C linker=rust-lld -C linker-flavor=ld.lld -C link-self-contained=yes"})
    runner = Path("target") / target / "release" / PACKAGE
    if elf(runner, arch) != (None, []):
        raise ValueError("the guest agent must be static (no interpreter or dynamic libraries)")
    install = scratch / "install"
    files, packages, sources = install_rpms(lock, install)
    root = scratch / "tools"
    root.mkdir()
    tools = ToolRoot(install, root, files, arch)
    for name in TOOLS:
        tools.binary(name, executable=True)
    helpers = {name: tools.binary(tools.locate(paths), executable=True)
               for name, paths in HELPERS.items()}
    tools.configure_rpm()
    tools.copy("etc/mke2fs.conf")
    smoke(root, helpers, scratch)
    profile = scratch / "profile"
    profile.write_bytes(canonical({
        "id": lock["id"], "bootstrap_id": lock["bootstrap_id"], "architecture": arch,
        "bootstrap_sha256": hashlib.sha256(canonical(lock)).hexdigest(),
    }))
    out = scratch / "out"
    out.mkdir()
    with (out / "native-runner.cpio").open("wb") as archive:
        subprocess.run([sys.executable, BUNDLE / "overlay.py", root, runner, profile,
                        helpers["modprobe"], helpers["mkfs.ext4"]], stdout=archive, check=True)
    write_notices(out, tools, packages, sources, target)
    subprocess.run(["tar", "--sort=name", "--mtime=@0", "--owner=0", "--group=0",
                    "--numeric-owner", "-C", out, "-cf", "-", "."], check=True)


if __name__ == "__main__":
    try:
        arch = os.environ["RUNNER_ARCH"]
        if arch != platform.machine():
            raise ValueError(f"runner requires a native {arch} container")
        lock = load_lock(BUNDLE / "locks" / f"{arch}.json", arch)
        if sys.argv[1:] == ["fetch"]:
            fetch(lock)
        elif sys.argv[1:] == ["assemble"]:
            with tempfile.TemporaryDirectory(prefix="obsr-runner-") as scratch:
                assemble(lock, Path(scratch))
        else:
            raise ValueError("expected fetch or assemble")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"cannot build native runner: {error}")
