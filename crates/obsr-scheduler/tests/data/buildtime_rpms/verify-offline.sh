#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Usage: bash verify-offline.sh /path/to/assignment-rpms /path/to/bootstrap-rpms
# OBSR_BUILDTIME_ASSIGNMENT_XML may name the claimed tar+recompress BuildInfo.
set -euo pipefail

fixture=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
keys=$(cd -- "$fixture/../../../../obsr-compat-qa/e2e/fixtures/base/keys" && pwd -P)
assignment=$(cd -- "${1:?expected assignment RPM directory}" && pwd -P)
bootstrap=$(cd -- "${2:?expected bootstrap RPM directory}" && pwd -P)
image=registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
cpu=$(awk '/^Cpus_allowed_list:/{split($2, a, /[-,]/); print a[1]}' /proc/self/status)
xml=()
if [[ -n ${OBSR_BUILDTIME_ASSIGNMENT_XML:-} ]]; then
    [[ -f $OBSR_BUILDTIME_ASSIGNMENT_XML ]]
    xml=(--volume "$(realpath -- "$OBSR_BUILDTIME_ASSIGNMENT_XML"):/assignment.xml:ro,Z")
fi

# The pinned Leap image supplies RPM and the verifier harness only. Each
# service runs in its own initially empty root, with no host RPMs or network.
docker run --rm -i --pull=never --platform linux/amd64 --network none --cpuset-cpus "$cpu" \
    --volume "$fixture/rpms.lock:/rpms.lock:ro,Z" --volume "$keys:/keys:ro,Z" \
    --volume "$assignment:/assignment:ro,Z" --volume "$bootstrap:/bootstrap:ro,Z" \
    "${xml[@]}" --entrypoint /bin/bash "$image" -eus -o pipefail <<'CONTAINER'
export LC_ALL=C
rpmkeys --import /keys/*.asc
declare -a tar_rpms=() recompress_rpms=()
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
    [[ -f $file ]] || { echo "missing locked RPM: $file" >&2; exit 1; }
    printf '%s  %s\n' "$digest" "$file" | sha256sum --check --quiet
    sigs=$(rpmkeys --checksig --verbose "$file")
    grep -Eq '\bSignature.*: OK$' <<< "$sigs"
    actual=$(rpm -qp --qf '%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH}' "$file")
    [[ $actual == "$name $epoch $version $release $arch" ]] || {
        printf 'Unexpected package identity: %s (%s)\n' "$file" "$actual" >&2
        exit 1
    }
    case $membership in
        tar) tar_rpms+=("$file") ;;
        recompress) recompress_rpms+=("$file") ;;
        both) tar_rpms+=("$file"); recompress_rpms+=("$file") ;;
        *) echo "invalid membership: $membership" >&2; exit 1 ;;
    esac
done < /rpms.lock
echo "Verified signatures, SHA-256 and NEVRA for ${#seen[@]} locked RPMs"

install_root() {
    local root=$1; shift
    mkdir -p "$root/work" "$root/dev" "$root/tmp"
    chmod 1777 "$root/tmp"
    mknod -m 666 "$root/dev/null" c 1 3
    rpmkeys --root "$root" --import /keys/*.asc
    rpm --root "$root" -i "$@"
}
install_root /tar-root "${tar_rpms[@]}"
install_root /recompress-root "${recompress_rpms[@]}"

if [[ -f /assignment.xml ]]; then
    cp /rpms.lock /assignment.xml /tar-root/work/
    chroot /tar-root /usr/bin/python3.13 - <<'PY'
from pathlib import Path
import xml.etree.ElementTree as ET

buildinfo = ET.parse("/work/assignment.xml").getroot()
if buildinfo.tag != "buildinfo":
    raise SystemExit("expected a single claimed buildinfo")
deps = {}
for dep in buildinfo.findall("bdep"):
    if dep.get("noinstall") in ("1", "true") or not dep.get("version"):
        continue
    deps.setdefault(dep.get("name"), []).append(dep)
pin_prefix = "obsr-buildtime-rpm-sha256:"
has_internal_pins = any(
    d.get("annotation", "").startswith(pin_prefix)
    for entries in deps.values() for d in entries
)
# Recipe dependencies outside the locked service closure are not installed
# by this verifier.
checked = 0
for line in Path("/work/rpms.lock").read_text().splitlines():
    if not line or line.startswith("#"):
        continue
    project, _, _, sha256, name, epoch, version, release, arch, _ = line.split()
    candidates = deps.get(name, [])
    if len(candidates) != 1:
        raise SystemExit(f"expected one installable claimed bdep for {name!r}, got {len(candidates)}")
    dep = candidates[0]
    expected = (project, "standard", "x86_64", epoch, version, release, arch)
    actual = (dep.get("project"), dep.get("repository"), dep.get("repoarch"),
              dep.get("epoch") or "0", dep.get("version"), dep.get("release"), dep.get("arch"))
    if actual != expected:
        raise SystemExit(f"claimed bdep {name!r}: expected {expected}, got {actual}")
    if has_internal_pins and dep.get("annotation") != pin_prefix + sha256:
        raise SystemExit(f"claimed bdep {name!r} does not pin the locked RPM SHA-256")
    checked += 1
print(f"Checked {checked} locked installable BuildInfo dependencies")
PY
fi

chroot /tar-root /bin/bash -e -o pipefail -s <<'TAR'
cd /work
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
/usr/lib/obs/service/tar --outdir /work/output
/usr/bin/python3.13 - <<'PY'
import tarfile

with tarfile.open("/work/output/fixture-1.2.tar") as archive:
    member = archive.getmember("fixture-1.2/module/payload")
    assert (member.mode, member.mtime) == (0o755, 1700000000)
    assert archive.extractfile(member).read() == b"OBSR-633 buildtime payload\n"
PY
TAR
cp /tar-root/work/output/fixture-1.2.tar /recompress-root/work/reference.tar
chroot /recompress-root /bin/bash -e -o pipefail -s <<'RECOMPRESS'
cd /work
mkdir -p sources output
cd sources
service=/usr/lib/obs/service/recompress
if "$service" --file '*.tar' --compression gz --outdir /work/output >/work/no-match.log 2>&1; then
    echo 'Expected no-match failure' >&2
    exit 1
fi
[[ $(</work/no-match.log) == *'Unknown file *.tar'* ]]
for fmt in gz bz2 xz zst; do
    cp /work/reference.tar fixture-1.2.tar
    "$service" --file '*.tar' --compression "$fmt" --outdir /work/output
    test ! -e fixture-1.2.tar

    archive=fixture-1.2.tar.$fmt
    # Independently decompress and compare the full original tar stream.
    case $fmt in
        gz)  gzip -dc "/work/output/$archive" ;;
        bz2) bzip2 -dc "/work/output/$archive" ;;
        xz)  xz -dc "/work/output/$archive" ;;
        zst) zstd -dc "/work/output/$archive" ;;
    esac | cmp - /work/reference.tar

    # With an existing target the service uses tar and diff to detect equality.
    mv "/work/output/$archive" .
    cp /work/reference.tar fixture-1.2.tar
    result=$("$service" --file '*.tar' --compression "$fmt" --outdir /work/output)
    [[ $result == "Identical target file $archive already exists, skipping.." ]]
    test ! -e "/work/output/$archive"
done
RECOMPRESS
echo 'Verified tar and recompress in separate clean Leap x86_64 roots'
CONTAINER
