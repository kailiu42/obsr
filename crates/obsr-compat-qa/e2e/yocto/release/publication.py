#!/usr/bin/env python3
"""Collect redacted E11 evidence from private downloads and the public feed."""

import argparse
import gzip
import hashlib
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from xml.etree import ElementTree as XML


MANIFEST = "build-manifest.json"
CHECKSUMS = "sha256sums"
SIGNATURE = "sha256sums.asc"
LEAF = "obsr-precise-leaf"
ESSENTIAL = (LEAF, "obsr-release-trust", "dropbear", "packagegroup-core-ssh-dropbear")
METADATA_LIMIT = 128 * 1024 * 1024
FILE_LIMIT = 64 * 1024 * 1024 * 1024
CHUNK = 1024 * 1024
REPOMD_NS = {"r": "http://linux.duke.edu/metadata/repo"}
PRIMARY_NS = {"p": "http://linux.duke.edu/metadata/common"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(entries):
    result = {}
    for key, value in entries:
        require(key not in result, f"duplicate entry: {key}")
        result[key] = value
    return result


def safe(path):
    require(
        all(part not in ("", ".", "..") for part in path.split("/"))
        and "\\" not in path
        and not any(ord(c) < 32 or ord(c) == 127 for c in path),
        f"invalid publication path: {path!r}",
    )
    return path


def component(value):
    require("/" not in safe(value), f"not a single path component: {value!r}")
    return value


def digest(value):
    require(re.fullmatch(r"[0-9a-f]{64}", value), "invalid SHA-256")
    return value


def size(value):
    require(type(value) is int and 0 <= value <= FILE_LIMIT, "invalid file size")
    return value


def measure(stream, limit=FILE_LIMIT, deadline=None):
    sha256 = hashlib.sha256()
    count = 0
    while chunk := stream.read(CHUNK):
        count += len(chunk)
        require(count <= limit, "file exceeds byte limit")
        require(deadline is None or time.monotonic() <= deadline, "sample exceeded time limit")
        sha256.update(chunk)
    return {"sha256": sha256.hexdigest(), "size": count}


def measured_bytes(data):
    return measure(io.BytesIO(data))


def bounded(stream, limit=METADATA_LIMIT):
    data = stream.read(limit + 1)
    require(len(data) <= limit, "metadata exceeds byte limit")
    return data


def read(path):
    with path.open("rb") as stream:
        return bounded(stream)


def file_inventory(tree):
    result = {}
    for path in tree.rglob("*"):
        relative = safe(path.relative_to(tree).as_posix())
        require(not path.is_symlink(), f"symlink in private downloads: {relative}")
        if not path.is_dir():
            require(path.is_file(), f"not a regular download: {relative}")
            with path.open("rb") as stream:
                result[relative] = measure(stream)
    return result


def call(*command):
    return subprocess.run(
        command, check=True, stdout=subprocess.PIPE, timeout=60, text=True
    ).stdout


class Trust:
    def __init__(self, scratch, key, fingerprint):
        self.key = key.resolve()
        self.fingerprint = fingerprint.upper()
        require(re.fullmatch(r"(?:[0-9A-F]{40}|[0-9A-F]{64})", self.fingerprint), "invalid key pin")
        home = scratch / "gnupg"
        home.mkdir(mode=0o700)
        self.gpg = ("gpg", "--batch", "--no-tty", "--no-options", "--homedir", str(home))
        self.check_key(self.key)
        call(*self.gpg, "--import", str(self.key))
        self.rpmdb = scratch / "rpmdb"

    def check_key(self, key):
        rows = call(*self.gpg, "--with-colons", "--show-keys", str(key)).splitlines()
        primaries = []
        next_fingerprint = False
        for row in rows:
            fields = row.split(":")
            if fields[0] in ("pub", "sub"):
                next_fingerprint = fields[0] == "pub"
            elif fields[0] == "fpr" and next_fingerprint:
                primaries.append(fields[9].upper())
                next_fingerprint = False
        require(primaries == [self.fingerprint], "key bytes did not match the single pinned key")

    def detached(self, data, signature, data_file, signature_file):
        output = call(*self.gpg, "--status-fd=1", "--verify", str(signature), str(data))
        rows = [line.split()[2:] for line in output.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
        require(
            len(rows) == 1 and len(rows[0]) == 10 and rows[0][-1].upper() == self.fingerprint,
            "detached signature was not made by the pinned key",
        )
        return {
            "primary_fingerprint": self.fingerprint,
            "signed_sha256": data_file["sha256"],
            "signature_sha256": signature_file["sha256"],
        }

    def rpm_command(self, package):
        if not self.rpmdb.exists():
            self.rpmdb.mkdir()
            call("rpm", "--dbpath", str(self.rpmdb), "--initdb")
            call("rpmkeys", "--dbpath", str(self.rpmdb), "--import", str(self.key))
        flags = ("--dbpath", str(self.rpmdb))
        output = call("rpmkeys", *flags, "--checksig", "--verbose", str(package))
        require(
            re.search(r"^\s*(?:Header )?.*\bSignature\b.*:\s+OK\s*$", output, re.MULTILINE),
            "RPM did not have a valid signature",
        )
        return call(
            "rpm", *flags, "-qp", "--queryformat",
            "%{NAME}\t%{ARCH}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{SHA256HEADER}\n",
            str(package),
        ).strip().split("\t")


def checksum_list(data):
    return unique(
        (safe(path), digest(sha256))
        for line in data.decode("utf-8").splitlines()
        for sha256, path in (line.split("  ", 1),)
    )


def manifest_metadata(data, sums, fingerprint):
    manifest = json.loads(data, object_pairs_hook=unique)
    require(manifest["schema"] == "obsr.yocto.build-manifest/1", "unknown manifest schema")
    signing = manifest["signing"]
    require(
        signing["key_fingerprint"].upper() == fingerprint
        and signing["checksums"] == CHECKSUMS and signing["signature"] == SIGNATURE,
        "manifest signing contract did not match the verified signature",
    )
    require(sums.get(MANIFEST) == measured_bytes(data)["sha256"], "signed manifest digest mismatch")
    return manifest


def feed_files(feed):
    return unique(
        (f"feed/{component(row['package_arch'])}/{safe(row['relative'])}",
         {"sha256": digest(row["sha256"]), "size": size(row["size"])})
        for row in feed["files"]
    )


def artifact_files(manifest):
    artifacts = {}
    for target in manifest["targets"].values():
        for row in target["artifacts"]:
            path = safe(row["path"])
            require(not path.startswith("feed/") and path not in (MANIFEST, CHECKSUMS, SIGNATURE),
                    f"artifact collides with publication metadata: {path}")
            artifact = {
                "kind": row["kind"],
                "file": {"sha256": digest(row["sha256"]), "size": size(row["size"])},
            }
            require(artifacts.setdefault(path, artifact) == artifact, f"conflicting artifact {path}")
    return artifacts


def layer_commit(context, project):
    commits = [layer["commit"] for layer in context["layers"] if layer["project"] == project]
    require(
        len(commits) == 1 and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commits[0]),
        "distinct fixture layer commit missing from signed origin context",
    )
    return commits[0]


def target_origin(manifest, path, expected_kind, layer_project):
    unit = path.split("/", 1)[0]
    targets = [
        target for target in manifest["targets"].values()
        if target["unit"] == unit and target["state"] == "succeeded" and not target["stale"]
        and target.get("source_unit", unit) == unit
        and any(
            artifact["path"] == path
            and (artifact["kind"] == expected_kind
                 or (expected_kind == "image" and artifact["kind"] == "rootfs"
                     and path.endswith(".ext4")))
            for artifact in target["artifacts"]
        )
    ]
    require(len(targets) == 1, f"selected {expected_kind} is not from one fresh build: {path}")
    origin = targets[0]["origin"]
    context = manifest["contexts"][origin["context_digest"]]
    require(context["digest"] == origin["context_digest"], "target origin context mismatch")
    coordinates = {key: origin[key] for key in ("plan_id", "job", "attempt")}
    require(all(type(number) is int and number > 0 for number in coordinates.values()),
            "invalid build origin coordinates")
    return dict(unit=unit, **coordinates), layer_commit(context, layer_project), context["release"]


def checked_index_entry(files, path, arch, name, version, sha256, file_size, content_sha256):
    require(path in files and files[path] == {"sha256": digest(sha256), "size": size(file_size)},
            f"native index does not match downloaded package {path}")
    return dict(path=path, arch=arch, name=component(name), version=version,
                sha256=sha256, size=file_size, content_sha256=digest(content_sha256))


def unpack_xml(path, expected):
    with gzip.open(path, "rb") as stream:
        raw = bounded(stream)
    if expected is not None:
        require(measured_bytes(raw) == expected, f"expanded repomd checksum mismatch: {path.name}")
    return XML.fromstring(raw)


def rpm_index(tree, trust, arch, feed, index_members):
    prefix = f"feed/{arch}/"
    repomd = prefix + "repodata/repomd.xml"
    signature = repomd + ".asc"
    proof = trust.detached(tree / repomd, tree / signature, feed[repomd], feed[signature])
    root = XML.fromstring(read(tree / repomd))
    require(root.tag == f"{{{REPOMD_NS['r']}}}repomd", "invalid repomd root")
    exported = repomd + ".key"
    require(exported in feed, "missing published RPM repository key")
    trust.check_key(tree / exported)
    metadata = {}
    seen_types = set()
    for record in root.findall("r:data", REPOMD_NS):
        kind = record.attrib["type"]
        require(kind not in seen_types, f"duplicate repomd metadata type: {kind}")
        seen_types.add(kind)
        href = record.find("r:location", REPOMD_NS).attrib["href"]
        location = prefix + "repodata/" + component(href.removeprefix("repodata/"))
        require(href.startswith("repodata/") and location not in metadata, "invalid repomd location")
        checksum = record.find("r:checksum", REPOMD_NS)
        expanded = record.find("r:open-checksum", REPOMD_NS)
        require(checksum.attrib["type"] == "sha256" and expanded.attrib["type"] == "sha256",
                "repomd metadata did not use SHA-256")
        measurement = {
            "sha256": digest(checksum.text), "size": size(int(record.findtext("r:size", namespaces=REPOMD_NS))),
        }
        require(feed.get(location) == measurement, f"repomd checksum mismatch: {location}")
        metadata[location] = measurement
        opened = unpack_xml(tree / location, {
            "sha256": digest(expanded.text),
            "size": size(int(record.findtext("r:open-size", namespaces=REPOMD_NS))),
        })
        if kind == "primary":
            primary = opened
    require("primary" in seen_types, "repomd lacks primary metadata")
    metadata_paths = {path for path in feed if path.startswith(prefix + "repodata/")}
    require(metadata_paths == set(metadata) | {repomd, signature, exported}, "RPM metadata inventory is not closed")
    index_members.update(metadata)
    require(primary.tag == f"{{{PRIMARY_NS['p']}}}metadata", "invalid RPM primary root")
    packages = []
    for record in primary.findall("p:package", PRIMARY_NS):
        require(record.attrib["type"] == "rpm", "non-RPM record in primary metadata")
        basename = component(record.find("p:location", PRIMARY_NS).attrib["href"])
        path = prefix + basename
        require(basename.endswith(".rpm") and path in feed, f"invalid RPM package path: {path}")
        name, package_arch, epoch, version, release, content = trust.rpm_command(tree / path)
        package_version = record.find("p:version", PRIMARY_NS).attrib
        require(
            (name, package_arch, epoch, version, release)
            == (record.findtext("p:name", namespaces=PRIMARY_NS),
                record.findtext("p:arch", namespaces=PRIMARY_NS),
                package_version["epoch"], package_version["ver"], package_version["rel"])
            and package_arch == arch,
            f"RPM header identity did not match primary metadata: {path}",
        )
        checksum = record.find("p:checksum", PRIMARY_NS)
        require(checksum.attrib["type"] == "sha256", "RPM primary package checksum is not SHA-256")
        package_size = record.find("p:size", PRIMARY_NS).attrib
        packages.append(checked_index_entry(
            feed, path, arch, name, f"{epoch}:{version}-{release}",
            checksum.text, int(package_size["package"]), content,
        ))
    require(int(primary.attrib["packages"]) == len(packages), "incorrect primary package count")
    return repomd, proof, packages


def control_paragraphs(data):
    for paragraph in re.split(r"\n(?:[ \t]*\n)+", data.decode("utf-8").strip("\n")):
        if not paragraph:
            continue
        fields = []
        for line in paragraph.splitlines():
            if line.startswith((" ", "\t")):
                require(fields, "invalid control continuation")
                key, value = fields[-1]
                fields[-1] = key, value + "\n" + line
            else:
                key, value = line.split(":", 1)
                fields.append((key.lower(), value.strip()))
        yield unique(fields)


def tar_member(stream, name, limit):
    with tarfile.open(fileobj=stream, mode="r|gz") as archive:
        for member in archive:
            if member.name.removeprefix("./") == name:
                require(member.isfile() and 0 < member.size <= limit, f"invalid IPK {name}")
                return bounded(archive.extractfile(member), limit)
    raise ValueError(f"IPK missing {name}")


def ipk_identity(path):
    limit = 32 * 1024 * 1024
    with path.open("rb") as stream:
        if stream.peek(8).startswith(b"!<arch>\n"):
            with subprocess.Popen(
                ("ar", "p", str(path), "control.tar.gz"), stdout=subprocess.PIPE
            ) as child:
                try:
                    control_archive = bounded(child.stdout, limit)
                except BaseException:
                    child.kill()
                    raise
                require(child.wait(timeout=60) == 0, "ar could not read IPK control archive")
        else:
            control_archive = tar_member(stream, "control.tar.gz", limit)
    control, = control_paragraphs(tar_member(io.BytesIO(control_archive), "control", CHUNK))
    return control["package"], control["architecture"], control["version"]


def ipk_index(tree, trust, arch, feed, index_members):
    prefix = f"feed/{arch}/"
    index = prefix + "Packages"
    signature = prefix + "Packages.sig"
    compressed = prefix + "Packages.gz"
    proof = trust.detached(tree / index, tree / signature, feed[index], feed[signature])
    with gzip.open(tree / compressed, "rb") as stream:
        expanded = measure(stream, METADATA_LIMIT)
    require(expanded == feed[index], "Packages.gz did not expand to the signed Packages")
    index_members[compressed] = expanded
    packages = []
    for row in control_paragraphs(read(tree / index)):
        basename = component(row["filename"])
        path = prefix + basename
        require(basename.endswith(".ipk") and path in feed, f"invalid IPK package path: {path}")
        name, package_arch, version = ipk_identity(tree / path)
        require(
            (name, package_arch, version) == (row["package"], row["architecture"], row["version"])
            and package_arch == arch,
            f"IPK control identity did not match Packages: {path}",
        )
        with (tree / path).open("rb") as stream:
            md5 = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
        require(md5 == row["md5sum"], f"IPK MD5Sum did not match: {path}")
        packages.append(checked_index_entry(
            feed, path, arch, name, version, row["sha256sum"], int(row["size"]), row["sha256sum"],
        ))
    return index, proof, packages


def runtime_package(format_name, arch, name):
    return not name.endswith(("-dbg", "-src")) and not (
        format_name == "rpm" and (arch in ("src", "nosrc") or name == "gpg-pubkey")
    )


def require_packages(expected, actual, message):
    missing = min((identity for identity in expected if identity not in actual), default=None)
    if missing is not None:
        arch, name = missing
        raise ValueError(f"{message}: {arch}/{name}")


def verify_rootfs(contents, identities, format_name):
    require(
        len(contents) <= CHUNK and re.fullmatch(r"[ -~\n\r\t]+", contents),
        "invalid BitBake image manifest text",
    )
    installed = set()
    for line in contents.removesuffix("\n").split("\n"):
        fields = line.split()
        require(len(fields) == 3, "expected name, architecture and version in BitBake image manifest")
        name, arch, _version = fields
        require(
            all(re.fullmatch(r"[A-Za-z0-9+._-]+", token) for token in (name, arch)),
            "invalid package identity in BitBake image manifest",
        )
        if not runtime_package(format_name, arch, name):
            continue
        # OE's RPM writer maps all -> noarch and replaces hyphens in
        # PACKAGE_ARCH. IPK uses the Architecture control field verbatim.
        if format_name == "rpm":
            arch = "noarch" if arch == "all" else arch.replace("-", "_")
        require((arch, name) not in installed, f"duplicate image package: {arch}/{name}")
        installed.add((arch, name))
    names = {name for _, name in installed}
    managers = ("dnf", "rpm") if format_name == "rpm" else ("opkg", "gnupg-gpg")
    for name in (*ESSENTIAL, *managers):
        require(name in names, f"BitBake image manifest omitted essential package: {name}")
    require(
        "kernel-image" in names or any(re.match(r"kernel-image-[0-9]", name) for name in names),
        "BitBake image manifest omitted essential package: kernel-image",
    )
    require_packages(installed, identities, "feed omitted a package installed in the BitBake image")
    return installed


def rootfs_capture(tree, image, path):
    # The lab driver supplies the real, versioned manifest from this image
    # attempt, independently of the publisher's download and feed inventory.
    basename = image.rsplit("/", 1)[-1]
    require(
        basename.endswith(".ext4") and path.name == basename.removesuffix(".ext4") + ".manifest"
        and not path.is_symlink() and path.is_file(),
        "BitBake image manifest is not the versioned companion of the selected ext4",
    )
    require(not path.resolve().is_relative_to(tree), "BitBake image manifest came from the publication download")
    with path.open("rb") as stream:
        contents = bounded(stream, CHUNK).decode("ascii")
    return dict(image_path=image, manifest_name=path.name, contents=contents)


def snapshot(args, trust):
    tree = args.root.resolve()
    require(tree.is_dir(), "private architecture download root is missing")
    inventory = file_inventory(tree)
    manifest_signature = trust.detached(
        tree / CHECKSUMS, tree / SIGNATURE, inventory[CHECKSUMS], inventory[SIGNATURE],
    )
    checksums = checksum_list(read(tree / CHECKSUMS))
    manifest = manifest_metadata(read(tree / MANIFEST), checksums, trust.fingerprint)
    feed = manifest["feed"]
    require(feed["format"] == args.format and type(feed["generation"]) is int and feed["generation"] > 0,
            "wrong feed format or generation")
    files = feed_files(feed)
    artifacts = artifact_files(manifest)
    declared = {MANIFEST: inventory[MANIFEST]}
    declared.update((path, artifact["file"]) for path, artifact in artifacts.items())
    declared.update(files)
    require(
        checksums == {path: entry["sha256"] for path, entry in declared.items()}
        and inventory == dict(declared, **{name: inventory[name] for name in (CHECKSUMS, SIGNATURE)}),
        "signed checksum/manifest/download inventories did not agree",
    )
    image_origin, source_commit, release = target_origin(manifest, safe(args.image), "image", args.layer)
    sdk_origin, sdk_commit, sdk_release = target_origin(manifest, safe(args.sdk), "sdk", args.layer)
    require(
        sdk_commit == source_commit and sdk_release == release and manifest["context"]["release"] == release
        and layer_commit(manifest["context"], args.layer) == source_commit,
        "published manifest, image and SDK did not come from the same fixture commit and release",
    )
    require(
        any(artifact["kind"] == "sbom" and artifact["file"]["size"] > 0 for artifact in artifacts.values()),
        "published release lacked SBOM bytes",
    )
    feed_origins = [feed["contexts"][origin["context_digest"]] for origin in feed["origins"].values()]
    require(
        any(context["release"] == release and layer_commit(context, args.layer) == source_commit
            for context in feed_origins if any(layer["project"] == args.layer for layer in context["layers"])),
        "terminal feed did not include an origin from the selected fixture commit",
    )
    indexes, signatures, members, packages = {}, {}, {}, []
    read_index = rpm_index if args.format == "rpm" else ipk_index
    for arch in sorted({path.split("/")[1] for path in files}):
        index, proof, entries = read_index(tree, trust, arch, files, members)
        indexes[arch] = files[index]["sha256"]
        signatures[arch] = proof
        packages.extend(entries)
    paths = unique((entry["path"], entry) for entry in packages)
    identities = unique(((entry["arch"], entry["name"]), entry) for entry in packages)
    suffix = "." + args.format
    require(
        paths.keys() == {path for path in files if path.endswith(suffix)}
        and {arch for arch, _ in identities} == indexes.keys()
        and sum(name == LEAF for _, name in identities) == 1
        and all(runtime_package(args.format, arch, name) for arch, name in identities),
        "native index does not cover the published runtime packages including the fixture leaf",
    )
    rootfs = rootfs_capture(tree, args.image, args.rootfs_manifest)
    verify_rootfs(rootfs["contents"], identities, args.format)
    return dict(
        generation=args.generation, composition=args.composition, repository=args.repository,
        arch=component(args.arch), release=release, layer_project=args.layer, source_commit=source_commit,
        image_sha256=inventory[args.image]["sha256"], sdk_sha256=inventory[args.sdk]["sha256"],
        image_origin=image_origin, sdk_origin=sdk_origin, rootfs=rootfs, packages=packages, indexes=indexes,
        feed_generation=feed["generation"], manifest_sha256=inventory[MANIFEST]["sha256"],
        manifest_signature=manifest_signature, inventory=inventory, checksums=checksums,
        artifacts=artifacts, feed_files=files, index_signatures=signatures, index_members=members,
    )


def comparisons(baseline, new, format_name):
    old = unique(((p["arch"], p["name"]), p) for p in baseline["packages"])
    current = unique(((p["arch"], p["name"]), p) for p in new["packages"])
    old_rootfs = verify_rootfs(baseline["rootfs"]["contents"], old, format_name)
    new_rootfs = verify_rootfs(new["rootfs"]["contents"], current, format_name)
    require_packages(old_rootfs, new_rootfs, "image package disappeared after the marker change")
    require_packages(old, current, "feed package disappeared after the marker change")
    changed = []
    for package in new["packages"]:
        arch, name, after = (package[key] for key in ("arch", "name", "version"))
        previous = old.get((arch, name))
        if previous is None or previous["version"] == after:
            continue
        before = previous["version"]
        if format_name == "rpm":
            import rpm

            def evr(version):
                epoch, tail = version.split(":", 1)
                version, release = tail.rsplit("-", 1)
                return epoch, version, release

            require(rpm.labelCompare(evr(after), evr(before)) > 0,
                    f"RPM version did not increase for {arch}/{name}")
            tool = "rpm.labelCompare"
        else:
            call("opkg", "compare-versions", after, ">", before)
            tool = "opkg compare-versions"
        changed.append(dict(name=name, arch=arch, before=before, after=after, tool=tool, ordering="greater"))
    return changed


class Directory(HTMLParser):
    def __init__(self, data):
        super().__init__()
        self.paths = []
        self.feed(data.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href is not None:
                directory = href.endswith("/")
                name = component(unquote(href.removesuffix("/"), errors="strict"))
                self.paths.append((name, directory))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def sample(args, trust, scratch):
    # Read the public repostore, not a local snapshot or a database pointer.
    # The signed manifest is the generation marker (the public route supplies
    # no generation header). Stable observations also reverify its checksum.
    parsed = urlsplit(args.url)
    require(parsed.scheme in ("http", "https") and parsed.hostname and not parsed.username
            and not parsed.password and not parsed.query and not parsed.fragment,
            "provide a public HTTP(S) architecture URL without credentials")
    base = args.url.rstrip("/") + "/"
    opener = build_opener(NoRedirect)
    deadline = time.monotonic() + args.timeout

    def get(path, reader, missing=False):
        remaining = deadline - time.monotonic()
        require(remaining > 0, "sample exceeded time limit")
        url = base + quote(path, safe="/")
        try:
            with opener.open(Request(url, headers={"Cache-Control": "no-cache"}),
                             timeout=min(remaining, 30)) as response:
                require(response.status == 200, f"unexpected publication response for {path}")
                return reader(response)
        except HTTPError as error:
            if missing and error.code == 404:
                return None
            raise

    pre = get(MANIFEST, bounded)
    pre_digest = measured_bytes(pre)["sha256"]
    sums = get(CHECKSUMS, bounded, missing=True)
    signature = get(SIGNATURE, bounded, missing=True)
    checksum_entries = None
    if sums is not None:
        try:
            checksum_entries = checksum_list(sums)
        except ValueError:
            # A concurrent flip may yield a different checksum list from
            # the pre-marker; classify it using the post-marker first.
            pass

    def list_feed(directory, depth=0):
        require(depth <= 2, "unexpected nesting in public feed")
        listing = get(directory + "/", bounded, missing=True)
        if listing is not None:
            for name, subdirectory in unique(Directory(listing).paths).items():
                path = f"{directory}/{name}"
                if subdirectory:
                    yield from list_feed(path, depth + 1)
                else:
                    measurement = get(path, lambda stream: measure(stream, deadline=deadline), missing=True)
                    if measurement is not None:
                        yield path, measurement

    observed = unique(list_feed("feed"))
    observed_artifacts = {}
    for path in checksum_entries or ():
        if path == MANIFEST or path.startswith("feed/"):
            continue
        measurement = get(path, lambda stream: measure(stream, deadline=deadline), missing=True)
        if measurement is not None:
            observed_artifacts[path] = measurement
    post = get(MANIFEST, bounded)
    post_digest = measured_bytes(post)["sha256"]
    markers = dict(phase=args.phase, pre_manifest_sha256=pre_digest, post_manifest_sha256=post_digest)
    if pre_digest != post_digest:
        return dict(kind="cross_generation", **markers)
    require(
        checksum_entries is not None and signature is not None,
        "stable snapshot missed its checksum list or signature",
    )
    checksums_file, signature_file = measured_bytes(sums), measured_bytes(signature)
    (scratch / CHECKSUMS).write_bytes(sums)
    (scratch / SIGNATURE).write_bytes(signature)
    proof = trust.detached(scratch / CHECKSUMS, scratch / SIGNATURE, checksums_file, signature_file)
    manifest = manifest_metadata(pre, checksum_entries, trust.fingerprint)
    feed = manifest["feed"]
    require(feed["format"] == args.format, "stable snapshot used the wrong format")
    declared = feed_files(feed)
    artifacts = artifact_files(manifest)
    require(
        checksum_entries == {
            MANIFEST: pre_digest,
            **{path: file["sha256"] for path, file in declared.items()},
            **{path: artifact["file"]["sha256"] for path, artifact in artifacts.items()},
        },
        "stable snapshot did not bind the entire manifest inventory to the signed checksums",
    )
    return dict(kind="stable", **markers, manifest_signature=proof, checksums=checksums_file,
                checksum_entries=checksum_entries,
                signature=signature_file, feed_generation=feed["generation"],
                declared_feed=declared, observed_feed=observed,
                declared_artifacts={path: artifact["file"] for path, artifact in artifacts.items()},
                observed_artifacts=observed_artifacts)


def load(path):
    return json.loads(read(path), object_pairs_hook=unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    snapshot_command = commands.add_parser("snapshot")
    snapshot_command.add_argument("root", type=Path, help="complete private architecture download tree")
    snapshot_command.add_argument("--generation", required=True, type=int)
    snapshot_command.add_argument(
        "--rootfs-manifest", required=True, type=Path,
        help="versioned BitBake IMAGE_MANIFEST from the successful image attempt (not a publisher download)",
    )
    for arg in ("composition", "repository", "arch", "layer", "image", "sdk"):
        snapshot_command.add_argument("--" + arg, required=True)
    sample_command = commands.add_parser("sample")
    sample_command.add_argument("url", help="public /repositories/.../<arch>/ URL")
    sample_command.add_argument("--phase", required=True,
                                choices=("before_closure", "switching", "after_switch"))
    sample_command.add_argument("--timeout", type=int, default=120)
    assemble = commands.add_parser("assemble")
    assemble.add_argument("baseline", type=Path)
    assemble.add_argument("new", type=Path)
    assemble.add_argument("samples", nargs="+", type=Path)
    for command in (snapshot_command, sample_command, assemble):
        command.add_argument("--format", choices=("rpm", "ipk"), required=True)
        command.add_argument("--fingerprint", required=True, help="independently pinned project key")
    for command in (snapshot_command, sample_command):
        command.add_argument("--key", type=Path, required=True, help="trusted project public key")
    args = parser.parse_args()
    if args.command == "assemble":
        baseline, new = load(args.baseline), load(args.new)
        evidence = dict(key_fingerprint=args.fingerprint.upper(), baseline=baseline, new=new,
                        comparisons=comparisons(baseline, new, args.format),
                        samples=[load(path) for path in args.samples])
    else:
        with tempfile.TemporaryDirectory(prefix="obsr-publication-") as temporary:
            scratch = Path(temporary)
            trust = Trust(scratch, args.key, args.fingerprint)
            evidence = snapshot(args, trust) if args.command == "snapshot" else sample(args, trust, scratch)
    json.dump(evidence, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, KeyError, OSError, ValueError, subprocess.SubprocessError, XML.ParseError,
            tarfile.TarError) as error:
        sys.exit(f"yocto publication: {error}")
