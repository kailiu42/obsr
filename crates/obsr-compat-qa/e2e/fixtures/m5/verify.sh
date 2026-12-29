#!/usr/bin/env bash
# Offline review of one operator-exported staging Verify capture. No API
# requests, image pulls, deployment changes, or legacy executor commands.
set -euo pipefail
umask 077

die() { printf 'm5 Verify: %s\n' "$*" >&2; exit 1; }
[[ $# == 2 ]] || die 'usage: verify.sh CAPTURE_DIR NEW_REPORT_DIR'
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
capture=$(realpath -e -- "$1")
report=$(realpath -m -- "$2")
[[ $report/ != "$capture/"* ]] || die 'report must be outside the input capture'

file() {
    [[ -f $1 && ! -L $1 && -s $1 ]] || die "missing or empty evidence: ${1#"$capture/"}"
}

file "$capture/capture.json"
spec=$(<"$capture/capture.json")
jq -es '
    def prefix: "^[A-Za-z0-9][A-Za-z0-9_.+~:-]*$";
    def component: type == "string" and test(prefix);
    def artifact:
        IN("_buildenv","_statistics") or
        (component and (IN("build.log","attempt.json","committed.json","worker.log","install.log","install.sh") | not));
    def sha: type == "string" and test("^[a-f0-9]{64}$");
    def image: type == "string" and
        test("^[a-zA-Z0-9./_:-]+@sha256:[a-f0-9]{64}$");
    def positive: type == "number" and . > 0 and . <= 9007199254740991 and floor == .;
    def role: if .backend == "kvm" then "worker" else "pod-worker" end;
    select(length == 1) | .[0] |
    .schema == 2 and .scope == "staging Verify" and
    (.images | type == "object" and keys == ["pod-worker", "worker"] and all(.[]; image)) and
    .images.worker != .images["pod-worker"] and
    (.images as $images | .cases |
        (map(.format) | sort) == ["apk","arch","deb","rpm"] and
        (map(.job_id) | unique | length) == 4 and
        all(.[];
            (.project | component and (split(":") | index("Verify") != null)) and
            (.repository | component) and (.package | component) and (.version | component) and
            (.source_revision | type == "string" and test("^[a-f0-9]{32}$")) and
            (.job_id | positive) and (.attempt | positive) and
            .committed == true and .outcome == "succeeded" and
            (.arch == "x86_64" or .arch == "aarch64") and
            (if .format == "rpm" then .isolation == "kvm" and .backend == "kvm"
             else .isolation == "vm" and .backend == "kata" or
                  .isolation == "any" and .backend == "userns" end) and
            .worker_image == $images[role] and
            (.build_log_sha256 | sha) and
            (.install_image | type == "string" and test("^sha256:[a-f0-9]{64}$")) and
            (.primary | component) and
            (.manifest | type == "object" and length >= 3 and has("_buildenv") and has("_statistics")
                and all(to_entries[]; (.key | artifact) and (.value | sha))) and
            (.manifest[.primary] | sha) and
            (.format as $f | .primary |
                if $f == "arch" then test("\\.pkg\\.tar\\.(zst|xz|gz)$")
                else endswith("." + $f) end)
        )
    )
' <<<"$spec" >/dev/null || die 'invalid capture, attempt, routing, image or artifact manifest'

# Validate all exported bytes before starting any offline installation.
for format in rpm deb arch apk; do
    row=$(jq -c --arg f "$format" '.cases[] | select(.format == $f)' <<<"$spec")
    dir=$capture/$format
    [[ -d $dir && ! -L $dir ]] || die "missing attempt directory: $format"
    file "$dir/build.log"
    file "$dir/attempt.json"
    jq -es --argjson row "$row" '
        select(length == 1) | .[0] |
        {job_id, attempt, source_revision, backend, worker_image, build_log_sha256}
        == ($row | {job_id, attempt, source_revision, backend, worker_image, build_log_sha256})
    ' "$dir/attempt.json" >/dev/null || die "$format: build log capture belongs to another attempt"
    # The operator exports this from the committed Job, not the artifact tree.
    # Join it to the same identity as the log, then compare the entire inventory.
    file "$dir/committed.json"
    jq -es --argjson row "$row" '
        def identity:
            {project, repository, package, arch, job_id, attempt, source_revision, committed, outcome};
        select(length == 1) | .[0] |
        identity == ($row | identity)
    ' "$dir/committed.json" >/dev/null || die "$format: committed Job receipt does not match the capture attempt"
    jq -es --argjson row "$row" '
        select(length == 1) | .[0].manifest == $row.manifest
    ' "$dir/committed.json" >/dev/null || die "$format: artifact manifest does not match the committed Job receipt"
    printf '%s  %s\n' "$(jq -r .build_log_sha256 <<<"$row")" "$dir/build.log" |
        sha256sum --check --status || die "$format: wrong build log bytes"
    backend=$(jq -r .backend <<<"$row")
    case "$backend" in
        kvm)
            file "$dir/worker.log"
            run=$(jq -r '"\(.job_id)\\.\(.attempt)"' <<<"$row")
            grep -F 'selected native KVM boot inputs' "$dir/worker.log" |
                grep -E "(run=\"?|\"run\":\"?)$run\\.[0-9]+([\"[:space:],}]|$)" >/dev/null ||
                die "$format: missing native KVM launch for this attempt"
            ;;
        kata|userns)
            grep -Fxq "[worker] native Pod ($backend)" "$dir/build.log" ||
                die "$format: missing native Pod marker"
            ;;
    esac
    while IFS=$'\t' read -r name sha; do
        file "$dir/$name"
        printf '%s  %s\n' "$sha" "$dir/$name" | sha256sum --check --status ||
            die "$format: wrong committed bytes for $name"
    done < <(jq -r '.manifest | to_entries[] | [.key,.value] | @tsv' <<<"$row")
done

for tool in docker syft timeout; do
    command -v "$tool" >/dev/null || die "missing tool: $tool"
done
mkdir -- "$report"
docker_offline() {
    timeout --kill-after=10s 180s docker run --rm --pull=never --network=none \
        --cap-drop=NET_RAW --security-opt=no-new-privileges --pids-limit=128 "$@"
}

for role in worker pod-worker; do
    image=$(jq -r --arg r "$role" '.images[$r]' <<<"$spec")
    docker image inspect --format '{{json .RepoDigests}}' "$image" |
        jq -e --arg image "$image" 'index($image) != null' >/dev/null ||
        die "preload the exact deployed $role manifest: $image"
    docker_offline --entrypoint rpm "$image" -qa --qf '%{NAME}\n' >"$report/$role.rpms"
    [[ -s $report/$role.rpms ]] || die "$role: empty RPM inventory"
    if grep -Exq 'build|build-mkbaselibs|obs-build' "$report/$role.rpms"; then
        die "$role: image contains a legacy build RPM"
    fi
    SYFT_CHECK_FOR_APP_UPDATE=false timeout --kill-after=10s 180s \
        syft "docker:$image" -o spdx-json >"$report/$role.spdx.json"
    jq -e '
        .spdxVersion | startswith("SPDX-")
    ' "$report/$role.spdx.json" >/dev/null
    jq -e '
        (.packages | length > 0) and
        all(.packages[]; (.name | test("^(build|build-mkbaselibs|obs-build)$") | not))
    ' "$report/$role.spdx.json" >/dev/null || die "$role: empty SBOM or legacy build package"
done

for format in rpm deb arch apk; do
    row=$(jq -c --arg f "$format" '.cases[] | select(.format == $f)' <<<"$spec")
    dir=$capture/$format
    mkdir -- "$report/$format"
    read -r image name version arch subject < <(jq -r \
        '[.install_image, .primary, .version, .arch, .package] | @tsv' <<<"$row")
    if [[ $format == deb ]]; then
        case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
    fi
    # The operator-owned verifier for a non-baseline binary runs *inside*
    # an empty network namespace, on the pinned image, with read-only inputs.
    if [[ -e $dir/install.sh ]]; then
        file "$dir/install.sh"
        docker_offline --volume "$dir:/evidence:ro" --entrypoint /bin/sh "$image" \
            -e /evidence/install.sh "/evidence/$name" "$version" "$arch" >"$report/$format/install.log"
    else
        case "$format:$subject" in
            rpm:patch|deb:patch|arch:which|apk:patch) ;;
            *) die "$format: supply an offline installer for $subject" ;;
        esac
        timeout --kill-after=10s 180s bash "$here/../../../scripts/builder-install.sh" \
            "$format" "$image" "$dir/$name" "$version" "$arch" >"$report/$format/install.log"
    fi
    [[ -s $report/$format/install.log ]] || die "$format: empty install evidence"
    cp -- "$dir/build.log" "$dir/attempt.json" "$dir/committed.json" "$report/$format/"
    [[ $format != rpm || ! -f $dir/worker.log ]] || cp -- "$dir/worker.log" "$report/$format/"
    while IFS= read -r item; do
        cp -- "$dir/$item" "$report/$format/"
    done < <(jq -r '.manifest | keys[]' <<<"$row")
done

cp -- "$capture/capture.json" "$report/"
printf 'Verified exported staging captures and offline installation for rpm, deb, arch, apk.\n'
