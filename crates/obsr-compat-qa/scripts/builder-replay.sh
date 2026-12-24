#!/usr/bin/env bash
# Run inside the dedicated, disposable worker sandbox, not on the host.
set -euo pipefail

if (( $# != 5 )); then
    printf 'Usage: %s INPUT INPUT_SHA256 OUTPUT ARCH JOBS\n' "$0" >&2
    exit 2
fi
input=$(realpath -e -- "$1")
manifest=$(realpath -e -- "$2")
output=$(realpath -m -- "$3")
arch=$4
jobs=$5
[[ $jobs =~ ^[1-9][0-9]*$ ]]

# The backend establishes the isolation boundary. This check catches a
# mistakenly networked runner; it does not attest sandbox isolation.
{
    read -r _
    read -r _
    read -r loopback _
    if [[ $loopback != lo: ]] || read -r _; then
        printf 'Refusing a worker sandbox with non-loopback network interfaces\n' >&2
        exit 2
    fi
} </proc/net/dev
test "$arch" = "$(uname -m)"
case "$output/" in "$input/"*) exit 2 ;; esac
[[ ! -e "$output" && ! -L "$output" ]]
root=$(dirname -- "$output")/root
case "$root/" in "$input/"*) exit 2 ;; esac

cd -- "$input"
# Verify both the bytes and the complete inventory. sha256sum --check alone
# would let an unlisted file influence recipe source discovery.
sealed_inventory=$(LC_ALL=C sort -k2 "$manifest")
special=$(find . -mindepth 1 ! -type d ! -type f -print -quit)
test -z "$special"
actual_inventory=$(
    find . -type f -printf '%P\0' |
        LC_ALL=C sort -z |
        xargs -0 -r sha256sum --
)
if [[ $actual_inventory != "$sealed_inventory" ]]; then
    printf 'Staged input does not match the locked inventory\n' >&2
    exit 2
fi
IFS= read -r recipe_name <recipe
[[ $recipe_name =~ ^[a-zA-Z0-9_+][a-zA-Z0-9_.+-]*$ && -f source/$recipe_name ]]
test -s build.conf
test -s rpmlist

# Require all package list entries to name a locked blob in this input.
# Other one-field lines are obs-build's ordered preinstall/vminstall flags.
while read -r name blob rest; do
    if [[ -n $blob ]]; then
        case "$name" in
            preinstall:|vminstall:|runscripts:|noinstall:|cbinstall:|cbpreinstall:) continue ;;
        esac
        if [[ -n $rest || $blob != "$input/packages/"* || ${blob#"$input/packages/"} == */* ||
              ! -f $blob ]]; then
            printf 'Unexpected dependency entry for %s\n' "$name" >&2
            exit 2
        fi
    fi
done <rpmlist

mkdir -- "$output"
install -m 0644 -- "$manifest" "$output/input.sha256"
rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' |
    LC_ALL=C sort >"$output/worker-toolchain.txt"
sha256sum /usr/bin/build /usr/lib/build/build-vm-podman /usr/lib/build/unpackarchive \
    >"$output/worker-tools.sha256"
readlink /proc/self/ns/net >"$output/netns.txt"
# obs-build can leave mounts inside this tree. The disposable sandbox owns
# teardown; deleting a mounted build root is not a safe substitute.
mkdir -- "$root"

status=0
started=$(date +%s%N)
/usr/bin/build --root "$root" --clean --changelog --baselibs-internal \
    --dist "$input/build.conf" --rpmlist "$input/rpmlist" \
    --logfile "$output/build.log" --arch "$arch" --jobs "$jobs" "$input/source/$recipe_name" \
    >"$output/console.log" 2>&1 || status=$?
finished=$(date +%s%N)
printf '%s\n' "$status" >"$output/obs-build.exit"
printf 'elapsed_ns=%s\njobs=%s\n' "$((finished - started))" "$jobs" >"$output/build-measurements.txt"
du -s --block-size=1 "$root" >>"$output/build-measurements.txt"
if [[ -e $root/.build.packages ]]; then
    results=$(realpath -e -- "$root/.build.packages")
    [[ "$results" == "$root/"* ]]
    # The resolved result may be the entire RPM or Debian topdir. Keep
    # exported package and metadata directories, not scratch build trees.
    while IFS= read -r -d '' artifact; do
        case "${artifact%%/*}" in
            RPMS|SRPMS|DEBS|SDEBS|ARCHPKGS|APKS|OTHER)
                install -D -m 0644 -- "$results/$artifact" "$output/results/$artifact"
                ;;
        esac
    done < <(find "$results" -type f -printf '%P\0')
fi
exit "$status"
