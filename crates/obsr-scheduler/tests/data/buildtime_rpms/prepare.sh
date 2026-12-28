#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Usage: bash prepare.sh /path/to/external-cache [--repository]
set -euo pipefail
export LC_ALL=C

fixture=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
stage_lock=$fixture/../../../../../deploy/staging/seed/base.lock
mkdir -p -- "${1:?expected an external cache directory}"
cache=$(cd -- "$1" && pwd -P)
case ${2:-} in
    ''|--repository) ;;
    *) echo 'expected optional --repository' >&2; exit 2 ;;
esac
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p -- "$cache/assignment" "$cache/bootstrap"

check() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

while read -r project role _ digest name _epoch _version _release _arch path; do
    [[ -n $project && $project != \#* ]] || continue
    [[ $project == SUSE:SLFO:1.2 || $project == openSUSE:Backports:SLE-16.0 ]]
    [[ $digest =~ ^[a-f0-9]{64}$ && $name =~ ^[a-zA-Z0-9._+-]+$ ]]
    [[ $path == "public/build/$project/standard/x86_64/_repository/$name.rpm" ]]
    target=$cache/assignment
    if [[ $role == bootstrap ]]; then target=$cache/bootstrap; fi
    if ! check "$digest" "$target/$name.rpm" >/dev/null 2>&1; then
        # Curl never follows redirects and can only fetch HTTPS from OBS.
        printf 'url = "https://api.opensuse.org/%s"\noutput = "%s/%s.rpm"\n' \
            "$path" "$scratch" "$name"
    fi
done < "$fixture/rpms.lock" > "$scratch/download"
if [[ -s $scratch/download ]]; then
    curl --disable --fail --fail-early --silent --show-error --proto '=https' \
        --globoff --parallel --parallel-max 8 --retry 3 --max-time 120 \
        --config "$scratch/download"
fi

# Prepare only packages not already supplied by the checked-in staging seed.
# Upload each archive to PUT /build/<project>/standard/x86_64/_repository/base.cpio
# after verify-offline.sh succeeds. This command does not contact staging.
awk '
    FILENAME == ARGV[1] && $1 !~ /^#/ && NF { seed[$2] = $1 " " $3 " " $4; next }
    FILENAME == ARGV[2] && $1 !~ /^#/ && NF {
        if (!($5 in seed)) print $1, $5;
        else if (seed[$5] != $1 " " $10 " " $4) {
            print "stage pin disagrees for " $5 > "/dev/stderr"; bad = 1;
        }
    }
    END { exit bad }
' "$stage_lock" "$fixture/rpms.lock" > "$scratch/stage-additions"

while read -r project role _ digest name _epoch _version _release _arch _path; do
    [[ -n $project && $project != \#* ]] || continue
    target=$cache/assignment
    if [[ $role == bootstrap ]]; then target=$cache/bootstrap; fi
    if [[ -f $scratch/$name.rpm ]]; then
        check "$digest" "$scratch/$name.rpm" || { echo "checksum mismatch: $name" >&2; exit 1; }
        mv -- "$scratch/$name.rpm" "$target/$name.rpm"
    else
        check "$digest" "$target/$name.rpm"
    fi
done < "$fixture/rpms.lock"

for project in openSUSE:Backports:SLE-16.0 SUSE:SLFO:1.2; do
    mapfile -t additions < <(awk -v project="$project" '$1 == project {print $2 ".rpm"}' "$scratch/stage-additions")
    if ((${#additions[@]} == 0)); then continue; fi
    out=$cache/staging/$project
    mkdir -p -- "$out"
    (cd -- "$cache/assignment"; printf '%s\0' "${additions[@]}" | cpio --quiet -o -0 -H newc) \
        > "$out/base.cpio"
    printf 'Staging upload for %s: %s\n' "$project" "$out/base.cpio"
done
if [[ ${2:-} == --repository ]]; then
    # Reproduce the checked-in staging repository, not a pool built from
    # just the anticipated service closure. Every candidate has a pinned
    # whole-file digest; the scheduler reads its original RPM header.
    awk '!/^#/ && NF { rows[$1,$2] = $0 } END { for (k in rows) print rows[k] }' \
        "$stage_lock" "$fixture/replay-overrides.lock" > "$scratch/repository.lock"
    awk '!/^#/ && NF { print $1, $5, $10, $4 }' "$fixture/rpms.lock" >> "$scratch/repository.lock"
    sort -u -o "$scratch/repository.lock" "$scratch/repository.lock"
    downloads=()
    while read -r project name path digest; do
        [[ $project == SUSE:SLFO:1.2 || $project == openSUSE:Backports:SLE-16.0 ]]
        [[ $name =~ ^[a-zA-Z0-9._+-]+$ && $digest =~ ^[a-f0-9]{64}$ ]]
        [[ $path == "public/build/$project/standard/x86_64/_repository/$name.rpm" ]]
        target=$cache/repository/$project/$name.rpm
        if check "$digest" "$target" >/dev/null 2>&1; then continue; fi
        mkdir -p -- "$cache/repository/$project" "$scratch/$project"
        for file in "$cache/assignment/$name.rpm" "$cache/bootstrap/$name.rpm"; do
            if check "$digest" "$file" >/dev/null 2>&1; then cp --reflink=auto -- "$file" "$target"; break; fi
        done
        if ! check "$digest" "$target" >/dev/null 2>&1; then
            downloads+=(--output "$scratch/$project/$name.rpm" "https://api.opensuse.org/$path")
        fi
    done < "$scratch/repository.lock"
    if ((${#downloads[@]})); then
        curl --disable --fail --fail-early --silent --show-error --proto '=https' \
            --globoff --parallel --parallel-max 12 --retry 3 --max-time 180 \
            "${downloads[@]}"
    fi
    invalid=0
    while read -r project name _path digest; do
        file=$scratch/$project/$name.rpm
        target=$cache/repository/$project/$name.rpm
        if [[ -f $file ]]; then
            if check "$digest" "$file"; then
                mv -- "$file" "$target"
            else
                printf 'checksum mismatch: %s/%s (expected %s)\n' "$project" "$name" "$digest" >&2
                invalid=1
            fi
        else
            check "$digest" "$target" || { echo "missing or changed: $project/$name" >&2; invalid=1; }
        fi
    done < "$scratch/repository.lock"
    ((invalid == 0))
    printf 'Verified %s locked repository RPMs in %s\n' "$(wc -l < "$scratch/repository.lock")" "$cache/repository"
fi
printf 'Verify: bash %q %q %q\n' "$fixture/verify-offline.sh" "$cache/assignment" "$cache/bootstrap"
