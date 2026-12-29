#!/usr/bin/env bash
# Exercise capture validation without Docker, Syft, or staging access.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
capture=$scratch/capture
bash_bin=$(type -P bash)
mkdir -p -- "$capture" "$scratch/bin"
for tool in dirname realpath jq grep sha256sum; do
    ln -s -- "$(type -P "$tool")" "$scratch/bin/$tool"
done

sha() {
    local digest
    digest=$(sha256sum <"$1")
    printf '%s' "${digest%% *}"
}

write_artifacts() {
    local dir=$1 primary=$2 attempt=$3 name manifest='{}'
    for name in _buildenv _statistics "$primary"; do
        printf '%s from attempt %s\n' "$name" "$attempt" >"$dir/$name"
        manifest=$(jq -c --arg name "$name" --arg digest "$(sha "$dir/$name")" \
            '.[$name] = $digest' <<<"$manifest")
    done
    printf '%s\n' "$manifest"
}

printf -v worker_digest '%064d' 1
printf -v pod_digest '%064d' 2
worker="example.invalid/worker@sha256:$worker_digest"
pod="example.invalid/pod-worker@sha256:$pod_digest"
job=40
for format in rpm deb arch apk; do
    ((job += 1))
    dir=$capture/$format
    mkdir -- "$dir"
    primary=patch-1-1.$format
    backend=userns isolation=any image=$pod
    case "$format" in
        rpm)
            backend=kvm isolation=kvm image=$worker
            printf 'selected native KVM boot inputs run=%s.7.1\n' "$job" >"$dir/worker.log"
            ;;
        arch) primary=patch-1-1.pkg.tar.zst ;;
    esac
    printf '[worker] native Pod (%s)\n' "$backend" >"$dir/build.log"
    manifest=$(write_artifacts "$dir" "$primary" 7)
    jq -n --arg format "$format" --arg primary "$primary" --arg backend "$backend" \
        --arg isolation "$isolation" --arg image "$image" --arg install "sha256:$worker_digest" \
        --arg log "$(sha "$dir/build.log")" --argjson job "$job" --argjson manifest "$manifest" '
        {format: $format, project: "QA:Verify", repository: "standard", package: "patch",
         source_revision: "0123456789abcdef0123456789abcdef", arch: "x86_64",
         job_id: $job, attempt: 7, committed: true, outcome: "succeeded",
         isolation: $isolation, backend: $backend, worker_image: $image,
         build_log_sha256: $log, install_image: $install, version: "1-1",
         primary: $primary, manifest: $manifest}
    ' >"$scratch/$format.json"
    jq '{job_id, attempt, source_revision, backend, worker_image, build_log_sha256}' \
        "$scratch/$format.json" >"$dir/attempt.json"
    jq '{project, repository, package, arch, job_id, attempt, source_revision, committed, outcome, manifest}' \
        "$scratch/$format.json" >"$dir/committed.json"
done
jq -s --arg worker "$worker" --arg pod "$pod" '
    {schema: 2, scope: "staging Verify", images: {worker: $worker, "pod-worker": $pod}, cases: .}
' "$scratch"/{rpm,deb,arch,apk}.json >"$capture/capture.json"

rejects() {
    local expected=$1 input=$2
    if PATH="$scratch/bin" "$bash_bin" "$here/verify.sh" "$input" "$scratch/report" \
        >"$scratch/stdout" 2>"$scratch/stderr"; then
        printf 'Unexpectedly accepted capture (wanted %s)\n' "$expected" >&2
        exit 1
    fi
    if ! grep -Fx "m5 Verify: $expected" "$scratch/stderr"; then
        cat "$scratch/stderr" >&2
        exit 1
    fi
    [[ ! -e $scratch/report ]]
}

# With only validation tools on PATH, the original reaches the installation gate.
rejects 'missing tool: docker' "$capture"

# Keep the original log and log receipt; replace every committed artifact and
# its declared hashes with a self-consistent result from the same Job's retry.
mixed=$scratch/mixed
cp -a -- "$capture" "$mixed"
foreign_manifest=$(write_artifacts "$mixed/deb" patch-1-1.deb 8)
jq --argjson manifest "$foreign_manifest" \
    '(.cases[] | select(.format == "deb") | .manifest) = $manifest' \
    "$capture/capture.json" >"$mixed/capture.json"
rejects 'deb: artifact manifest does not match the committed Job receipt' "$mixed"

# The new receipt agrees with the substituted files, but not the original log attempt.
jq --argjson manifest "$foreign_manifest" '.attempt = 8 | .manifest = $manifest' \
    "$capture/deb/committed.json" >"$mixed/deb/committed.json"
rejects 'deb: committed Job receipt does not match the capture attempt' "$mixed"

rm -- "$mixed/deb/committed.json"
rejects 'missing or empty evidence: deb/committed.json' "$mixed"
