#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Fixture: bash verify-offline.sh /path/to/assignment-rpms /path/to/bootstrap-rpms
# Replay: OBSR_BUILDTIME_ASSIGNMENT_XML=/path/to/claimed.xml \
#         OBSR_BUILDTIME_REPO_CACHE=/path/to/cache bash verify-offline.sh
# Replay needs python3 on the host and the pinned image in local Docker.
# Use OBSR_BUILDTIME_SERVICE_CLOSURE_ONLY=1 to project the assigned RPMs onto
# the locked service closures (including their bootstrap) instead of all bdeps.
set -euo pipefail

fixture=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
keys=$(cd -- "$fixture/../../../../obsr-compat-qa/e2e/fixtures/base/keys" && pwd -P)
stage_lock=$fixture/../../../../../deploy/staging/seed/base.lock
image=registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
cpu=$(awk '/^Cpus_allowed_list:/{split($2, a, /[-,]/); print a[1]}' /proc/self/status)

assignment_plan() {
    python3 - "$fixture/rpms.lock" "$stage_lock" "$fixture/replay-overrides.lock" "$@" <<'PY'
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

service_lock, stage_lock, override_lock, xml, mode = sys.argv[1:]
projects = {"SUSE:SLFO:1.2", "openSUSE:Backports:SLE-16.0"}
pin_prefix = "obsr-buildtime-rpm-sha256:"


def rows(path):
    for line in Path(path).read_text().splitlines():
        if line and not line.startswith("#"):
            yield line.split()


def check_lock_row(project, name, path, digest):
    if (project not in projects or not re.fullmatch(r"[A-Za-z0-9._+-]+", name)
            or path != f"public/build/{project}/standard/x86_64/_repository/{name}.rpm"
            or not re.fullmatch(r"[a-f0-9]{64}", digest)):
        raise SystemExit(f"invalid RPM lock row for {project}/{name}")


def repository_pins(lock):
    pins = {}
    for project, name, path, digest in rows(lock):
        check_lock_row(project, name, path, digest)
        key = (project, name)
        if key in pins:
            raise SystemExit(f"duplicate RPM lock row in {lock} for {project}/{name}")
        pins[key] = digest
    return pins


repo_pins = {}
overrides = {}
if mode != "fixture":
    repo_pins = repository_pins(stage_lock)
    overrides = repository_pins(override_lock)
    for project, name in overrides.keys() - repo_pins.keys():
        raise SystemExit(f"replay override missing from staging lock: {project}/{name}")
    repo_pins.update(overrides)

closure = {}
for project, _, _, digest, name, epoch, version, release, arch, path in rows(service_lock):
    check_lock_row(project, name, path, digest)
    if name in closure:
        raise SystemExit(f"duplicate service RPM lock row for {name}")
    closure[name] = ((project, "standard", "x86_64", epoch, version, release, arch), digest)
    if (project, name) in overrides:
        raise SystemExit(f"replay override overlaps locked service RPM {project}/{name}")
    if mode != "fixture" and repo_pins.setdefault((project, name), digest) != digest:
        raise SystemExit(f"staging and service locks disagree for {project}/{name}")

buildinfo = ET.parse(xml).getroot()
if buildinfo.tag != "buildinfo":
    raise SystemExit("expected a single claimed buildinfo")
deps = [
    dep for dep in buildinfo.findall("bdep")
    if dep.get("noinstall") not in ("1", "true")
    and dep.get("version") and dep.get("srcmd5") is None
    and dep.get("repoarch") not in ("src", "nosrc")
    and dep.get("arch") not in ("src", "nosrc")
    and (dep.get("binary") is None or dep.get("binary").endswith(".rpm"))
]
require_pins = mode != "fixture" or any(
    dep.get("annotation", "").startswith(pin_prefix) for dep in deps
)
seen = set()
for dep in deps:
    name = dep.get("name")
    if name not in closure and mode != "full":
        continue
    if name in seen:
        raise SystemExit(f"duplicate installable claimed RPM bdep {name!r}")
    seen.add(name)
    project, repo, repoarch = (dep.get(key) for key in ("project", "repository", "repoarch"))
    epoch = dep.get("epoch") or "0"
    version, release, arch = (dep.get(key) for key in ("version", "release", "arch"))
    if name in closure:
        expected, digest = closure[name]
        actual = (project, repo, repoarch, epoch, version, release, arch)
        if actual != expected:
            raise SystemExit(f"claimed bdep {name!r}: expected {expected}, got {actual}")
        if require_pins and dep.get("annotation") != pin_prefix + digest:
            raise SystemExit(f"claimed bdep {name!r} does not pin the locked RPM SHA-256")
    if mode == "fixture":
        continue

    digest = repo_pins.get((project, name))
    if not digest or (repo, repoarch) != ("standard", "x86_64"):
        raise SystemExit(f"no staging RPM lock entry for {project}/{repo}/{repoarch}/{name}")
    if (not re.fullmatch(r"[0-9]+", epoch)
            or any(not value or not re.fullmatch(r"[A-Za-z0-9._+~^%-]+", value)
                   for value in (version, release))
            or arch not in ("x86_64", "noarch")):
        raise SystemExit(f"incomplete or invalid RPM identity for claimed bdep {name!r}")
    binary = dep.get("binary")
    # Direct repository uploads retain their physical filename, which can be
    # the alias NAME.rpm. Build results can instead use the versioned filename.
    filenames = (f"{name}.rpm", f"{name}-{version}-{release}.{arch}.rpm")
    if (binary is not None or name in closure) and binary not in filenames:
        raise SystemExit(f"unexpected binary for claimed RPM bdep {name!r}: {binary!r}")
    hdrmd5 = dep.get("hdrmd5", "")
    if not re.fullmatch(r"[a-f0-9]{32}", hdrmd5):
        raise SystemExit(f"missing or invalid hdrmd5 for claimed RPM bdep {name!r}")
    if (project, name) in overrides:
        print(f"Replay selects locked repository override {project}/{name}-{version}-{release}.{arch}",
              file=sys.stderr)
    print(digest, name, epoch, version, release, arch, hdrmd5, f"/repository/{project}/{name}.rpm")

if missing := closure.keys() - seen:
    raise SystemExit(f"missing installable claimed service RPM bdeps: {', '.join(sorted(missing))}")
print(f"Checked {len(closure)} locked installable BuildInfo dependencies", file=sys.stderr)
if mode == "closure":
    print(f"Replay projects {len(deps)} assigned RPMs onto the {len(seen)}-RPM service closure "
          "(including its assigned bootstrap)", file=sys.stderr)
elif mode == "full":
    print(f"Replay installs all {len(seen)} ordinary installable assigned RPMs", file=sys.stderr)
PY
}

xml=${OBSR_BUILDTIME_ASSIGNMENT_XML:-}
if [[ -n ${OBSR_BUILDTIME_REPO_CACHE:-} ]]; then
    [[ $# == 0 ]] || { echo 'Replay takes no positional arguments' >&2; exit 1; }
    repository=$(cd -- "$OBSR_BUILDTIME_REPO_CACHE/repository" && pwd -P)
    mode=full
    if [[ ${OBSR_BUILDTIME_SERVICE_CLOSURE_ONLY:-} == 1 ]]; then
        mode=closure
    fi
    scratch=$(mktemp -d)
    trap 'rm -rf -- "$scratch"' EXIT
    assignment_plan "${xml:?replay requires a claimed BuildInfo XML file}" "$mode" > "$scratch/replay-plan"
    mounts=(--volume "$repository:/repository:ro,Z" --volume "$scratch/replay-plan:/replay-plan:ro,Z")
else
    assignment=$(cd -- "${1:?expected assignment RPM directory}" && pwd -P)
    bootstrap=$(cd -- "${2:?expected bootstrap RPM directory}" && pwd -P)
    if [[ -n $xml ]]; then
        assignment_plan "$xml" fixture
    fi
    mounts=(--volume "$assignment:/assignment:ro,Z" --volume "$bootstrap:/bootstrap:ro,Z")
fi

# The pinned image supplies RPM and the harness only. Each install root is
# initially empty and uses only checked local RPMs, with no network.
docker run --rm -i --pull=never --platform linux/amd64 --network none --cpuset-cpus "$cpu" \
    --volume "$fixture/rpms.lock:/rpms.lock:ro,Z" --volume "$keys:/keys:ro,Z" \
    "${mounts[@]}" --entrypoint /bin/bash "$image" -eus -o pipefail <<'CONTAINER'
export LC_ALL=C
rpmkeys --import /keys/*.asc

verify_rpm() {
    local file=$1 digest=$2 expected=$3 hdrmd5=${4:-} sigs actual
    [[ -f $file ]] || { echo "missing locked RPM: $file" >&2; exit 1; }
    printf '%s  %s\n' "$digest" "$file" | sha256sum --check --quiet
    sigs=$(rpmkeys --checksig --verbose "$file")
    grep -Eq '\bSignature.*: OK$' <<< "$sigs"
    actual=$(rpm -qp --qf '%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH} %|SIGMD5?{%{SIGMD5}}:{%{SHA256HEADER}}|' "$file")
    if [[ ${actual% *} != "$expected" ]]; then
        printf 'Unexpected package identity: %s (%s)\n' "$file" "${actual% *}" >&2
        exit 1
    fi
    # OBS takes the first 16 bytes when the RPM uses SHA-256HEADER, not SIGMD5.
    actual=${actual##* }
    if [[ -n $hdrmd5 && ${actual:0:32} != "$hdrmd5" ]]; then
        printf 'Unexpected claimed header checksum: %s (%.32s)\n' "$file" "$actual" >&2
        exit 1
    fi
}

install_root() {
    local root=$1; shift
    mkdir -p "$root/work" "$root/dev" "$root/tmp"
    chmod 1777 "$root/tmp"
    mknod -m 666 "$root/dev/null" c 1 3
    rpmkeys --root "$root" --import /keys/*.asc
    rpm --root "$root" -i "$@"
}

if [[ -f /replay-plan ]]; then
    replay_rpms=()
    while read -r digest name epoch version release arch hdrmd5 file; do
        verify_rpm "$file" "$digest" "$name $epoch $version $release $arch" "$hdrmd5"
        replay_rpms+=("$file")
    done < /replay-plan
    echo "Verified signatures, SHA-256, NEVRA and hdrmd5 for ${#replay_rpms[@]} assigned RPMs"
    tar_root=/replay-root
    recompress_root=$tar_root
    install_root "$tar_root" "${replay_rpms[@]}"
else
    tar_rpms=() recompress_rpms=()
    declare -A seen=()
    while read -r project role membership digest name epoch version release arch path; do
        [[ -n $project && $project != \#* ]] || continue
        [[ $project == SUSE:SLFO:1.2 || $project == openSUSE:Backports:SLE-16.0 ]]
        [[ $digest =~ ^[a-f0-9]{64}$ && $name =~ ^[a-zA-Z0-9._+-]+$ ]]
        [[ $path == "public/build/$project/standard/x86_64/_repository/$name.rpm" ]]
        [[ ! ${seen[$name]+duplicate} ]]
        seen[$name]=1
        case $role in
            bootstrap) file=/bootstrap/$name.rpm ;;
            service|runtime) file=/assignment/$name.rpm ;;
            *) echo "invalid role: $role" >&2; exit 1 ;;
        esac
        verify_rpm "$file" "$digest" "$name $epoch $version $release $arch"
        case $membership in
            tar) tar_rpms+=("$file") ;;
            recompress) recompress_rpms+=("$file") ;;
            both) tar_rpms+=("$file"); recompress_rpms+=("$file") ;;
            *) echo "invalid membership: $membership" >&2; exit 1 ;;
        esac
    done < /rpms.lock
    echo "Verified signatures, SHA-256 and NEVRA for ${#seen[@]} locked RPMs"
    tar_root=/tar-root
    recompress_root=/recompress-root
    install_root "$tar_root" "${tar_rpms[@]}"
    install_root "$recompress_root" "${recompress_rpms[@]}"
fi

chroot "$tar_root" /bin/bash -e -o pipefail -s <<'TAR'
mkdir -p /work/tar
cd /work/tar
mkdir -p input/fixture-1.2/module sources output
printf 'OBSR-633 buildtime payload\n' > input/fixture-1.2/module/payload
chmod 0755 input/fixture-1.2/module/payload
touch -d @1700000000 input/fixture-1.2/module{,/payload}
(
    cd input
    printf '%s\n' fixture-1.2/module fixture-1.2/module/payload |
        cpio --quiet -o -H newc --reproducible --owner=0:0
) > sources/fixture-1.2.obscpio
cd sources
printf 'name: fixture\nversion: 1.2\nmtime: 1700000000\n' > fixture.obsinfo
cpio --quiet -idm < fixture-1.2.obscpio
rm fixture-1.2.obscpio
/usr/bin/python3.13 -c 'import yaml, six; from dateutil import parser; assert parser.isoparse("2026-12-28").year == 2026'
/usr/lib/obs/service/tar --outdir /work/tar/output
/usr/bin/python3.13 - <<'PY'
import tarfile

with tarfile.open("/work/tar/output/fixture-1.2.tar") as archive:
    member = archive.getmember("fixture-1.2/module/payload")
    assert (member.mode, member.mtime) == (0o755, 1700000000)
    assert archive.extractfile(member).read() == b"OBSR-633 buildtime payload\n"
PY
TAR
reference=/work/tar/output/fixture-1.2.tar
if [[ $tar_root != "$recompress_root" ]]; then
    cp "$tar_root$reference" "$recompress_root/work/reference.tar"
    reference=/work/reference.tar
fi
chroot "$recompress_root" /bin/bash -e -o pipefail -s -- "$reference" <<'RECOMPRESS'
reference=$1
mkdir -p /work/recompress
cd /work/recompress
mkdir -p sources output
cd sources
service=/usr/lib/obs/service/recompress
outdir=/work/recompress/output
if "$service" --file '*.tar' --compression gz --outdir "$outdir" >../no-match.log 2>&1; then
    echo 'Expected no-match failure' >&2
    exit 1
fi
[[ $(<../no-match.log) == *'Unknown file *.tar'* ]]
for fmt in gz bz2 xz zst; do
    cp "$reference" fixture-1.2.tar
    "$service" --file '*.tar' --compression "$fmt" --outdir "$outdir"
    test ! -e fixture-1.2.tar

    archive=fixture-1.2.tar.$fmt
    # Independently decompress and compare the full original tar stream.
    case $fmt in
        gz)  gzip -dc "$outdir/$archive" ;;
        bz2) bzip2 -dc "$outdir/$archive" ;;
        xz)  xz -dc "$outdir/$archive" ;;
        zst) zstd -dc "$outdir/$archive" ;;
    esac | cmp - "$reference"

    # With an existing target the service uses tar and diff to detect equality.
    mv "$outdir/$archive" .
    cp "$reference" fixture-1.2.tar
    result=$("$service" --file '*.tar' --compression "$fmt" --outdir "$outdir")
    [[ $result == "Identical target file $archive already exists, skipping.." ]]
    test ! -e "$outdir/$archive"
done
RECOMPRESS
if [[ $tar_root == "$recompress_root" ]]; then
    echo 'Verified tar and recompress end-to-end in one clean Leap x86_64 assignment replay root'
else
    echo 'Verified tar and recompress in separate clean Leap x86_64 fixture roots'
fi
CONTAINER
