#!/usr/bin/env python3
"""Regenerate lock.tsv from prjconf and the pinned Arch Archive snapshot.

Run `python3 seed-lock.py > /tmp/arch-lock.tsv`, then replace the lock after
reviewing the diff. GnuPG uses only the supplied release keys. If updating
the snapshot introduces new packagers, review their keys against the official
archlinux-keyring release before adding them to seed-keyring.asc.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time
from urllib.request import urlopen


ARCHIVE = "https://archive.archlinux.org/repos/2026/12/01/"
SNAPSHOT_END = "1796169600"  # 2026-12-02 00:00 UTC
HERE = Path(__file__).resolve().parent


def repo_metadata(repo):
    directory = f"{repo}/os/x86_64/"
    with urlopen(f"{ARCHIVE}{directory}{repo}.db", timeout=60) as response:
        blob = response.read()
    with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
        for member in archive:
            if member.isfile() and member.name.endswith("/desc"):
                entry = archive.extractfile(member).read().decode()
                fields = dict(field.split("\n", 1) for field in entry.strip().split("\n\n"))
                yield fields["%NAME%"], (directory, fields)


def closure(packages):
    config = {}
    for line in (HERE / "prjconf").read_text().splitlines():
        key, value = line.split(":", 1)
        config[key] = value.split()
    pending = config["Preinstall"] + config["VMinstall"] + config["Support"]
    provides = {}
    for name, (_, fields) in packages.items():
        for entry in fields.get("%PROVIDES%", "").splitlines():
            provides.setdefault(re.split(r"[<=>]", entry)[0], []).append((name, entry))
    selected = set()
    while pending:
        dep = pending.pop()
        name = re.split(r"[<=>]", dep)[0]
        if name not in packages:
            candidates = provides[name]
            if dep != name:
                # Versioned virtuals in this snapshot are exact SONAME dependencies.
                candidates = [(name, entry) for name, entry in candidates if entry == dep]
            providers = {name for name, _ in candidates}
            preferred = providers.intersection(config["Prefer"])
            if len(preferred) == 1:
                providers = preferred
            if len(providers) != 1:
                raise ValueError(f"select a provider for {dep}: {sorted(providers)}")
            name = providers.pop()
        if name not in selected:
            selected.add(name)
            pending.extend(packages[name][1].get("%DEPENDS%", "").splitlines())
    return sorted(selected)


def fetch(url, *args):
    curl = ["curl", "--disable", "--fail", "--silent", "--show-error", "--max-time", "120"]
    for attempt in range(3):
        result = subprocess.run(curl + [*args, url], stdout=subprocess.PIPE)
        # Archive occasionally closes an in-flight transfer or TLS handshake.
        if result.returncode not in {28, 35, 52, 56} or attempt == 2:
            result.check_returncode()
            return result.stdout
        time.sleep(2 ** attempt)


def verify(gpg, work, package):
    directory, fields = package
    filename = fields["%FILENAME%"]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9@._+:~-]*-(x86_64|any)\.pkg\.tar\.zst", filename):
        raise ValueError(f"invalid Arch package filename: {filename}")
    path = directory + filename
    file = work / filename
    fetch(ARCHIVE + path, "-o", str(file))
    with file.open("rb") as blob:
        digest = hashlib.file_digest(blob, "sha256").hexdigest()
    size = file.stat().st_size
    if digest != fields["%SHA256SUM%"] or size != int(fields["%CSIZE%"]):
        raise ValueError(f"archive package does not match snapshot index: {path}")
    signature = fetch(ARCHIVE + path + ".sig")
    if signature != base64.b64decode(fields["%PGPSIG%"], validate=True):
        raise ValueError(f"archive signature does not match snapshot index: {path}.sig")
    sig = file.with_name(file.name + ".sig")
    sig.write_bytes(signature)
    result = subprocess.run(
        gpg + ["--status-fd", "1", "--verify", str(sig), str(file)],
        capture_output=True, text=True,
    )
    status = result.stdout.splitlines()
    valid = [line.split() for line in status if line.startswith("[GNUPG:] VALIDSIG ")]
    if result.returncode or len(valid) != 1 or sum(line.startswith("[GNUPG:] GOODSIG ") for line in status) != 1:
        raise ValueError(f"archive signature did not validate: {path}\n{result.stderr}")
    return path, size, digest, len(signature), hashlib.sha256(signature).hexdigest(), valid[0][-1]


def main():
    packages = dict(repo_metadata("extra"))
    packages.update(repo_metadata("core"))
    names = closure(packages)
    with TemporaryDirectory() as directory:
        work = Path(directory)
        home = work / "gnupg"
        home.mkdir(mode=0o700)
        keyring = Path(sys.argv[1]) if len(sys.argv) == 2 else HERE / "seed-keyring.asc"
        gpg = [
            "gpg", "--no-options", "--batch", "--no-autostart", "--homedir", str(home),
            "--no-auto-key-retrieve", "--faked-system-time", SNAPSHOT_END,
        ]
        subprocess.run(gpg + ["--import", str(keyring)], check=True)
        with ThreadPoolExecutor(max_workers=4) as downloads:
            rows = list(downloads.map(lambda name: verify(gpg, work, packages[name]), names))
    print(f"# Arch Archive snapshot: {ARCHIVE}")
    print("# Release keys: archlinux-keyring 20260909; see seed-keyring.tsv")
    print("# package_path\tbytes\tsha256\t.sig bytes\t.sig sha256\tprimary fingerprint")
    for row in rows:
        print(*row, sep="\t")


if __name__ == "__main__":
    main()
