#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob
umask 077
export LC_ALL=C

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd -- "$here/../../.." && pwd -P)
fixtures="$here/../fixtures/pesign"
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT

die() { printf 'pesign: %s\n' "$*" >&2; exit 1; }

verify_tool() {
    cargo run --quiet --locked --manifest-path "$root/Cargo.toml" \
        -p obsr-compat-qa --example pesign -- "$@"
}

sha() {
    local result
    result=$(sha256sum)
    printf '%s\n' "${result%% *}"
}

identity() {
    # Signature verification uses verify_header and its isolated keyring.
    rpm -qp --nosignature \
        --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%|SOURCEPACKAGE?{src}:{%{ARCH}}|\n' "$1"
}

verify_header() {
    local result
    if ! result=$(rpmkeys --dbpath "$1" --checksig --verbose "$2" 2>&1); then
        die "$result"
    fi
    if [[ ! "$result" =~ Header[[:blank:]]+V[0-9]+[[:blank:]]+RSA/[[:alnum:]-]+[[:blank:]]+Signature,[[:blank:]]+key[[:blank:]]+ID[[:blank:]]+[[:xdigit:]]+:[[:blank:]]+OK ]]; then
        die "no verified RSA header signature in $2: $result"
    fi
}

extract_member() (
    # cpio writes only stdout; never restore paths, links, modes or ownership.
    # Bound the extracted file, including a decompression expansion.
    ulimit -f 262144
    rpm2cpio "$1" | cpio --quiet -i --to-stdout -- ".$2" > "$3"
    [[ -s "$3" ]] || die "$1: no payload member $2"
)

verify_target() (
    local kind=$1 package=$2 entry=$3 cert=$4 file=$5
    ulimit -f 262144
    extract_member "$package" "$entry" "$file"
    case "$kind:$entry" in
        module:*.ko.xz) xz -dc -- "$file" > "$file.ko" ;;
        module:*.ko.gz) gzip -dc -- "$file" > "$file.ko" ;;
        module:*.ko.zst) zstd -qdc -- "$file" > "$file.ko" ;;
        module:*.ko|module:*.mod) mv -- "$file" "$file.ko" ;;
        module:*) die "unsupported module path: $entry" ;;
        pe:*) "${OBSR_PESIGN_SBVERIFY:-sbverify}" --cert "$cert" "$file" ;;
    esac
    if [[ $kind == module ]]; then
        verify_tool module "$cert" "$file.ko"
    fi
)

verify_evidence() {
    local evidence=$1 scratch=$2 cert file nevra digest kind base entry actual target
    local modules=0 images=0 source=0 exempt=0
    local -A identities=() payloads=() packages=() targets=()
    cert="$evidence/_projectcert.crt"
    mkdir -- "$scratch" "$scratch/rpmdb"
    rpmkeys --dbpath "$scratch/rpmdb" --import "$evidence/project.asc"
    openssl x509 -in "$cert" -noout -sha256 -fingerprint

    while IFS=$'\t' read -r kind nevra digest || [[ -n $kind ]]; do
        [[ -n $nevra && ! ${identities[$nevra]+set} ]] || die "invalid or duplicate RPM identity: $nevra"
        case "$kind:$digest" in
            repacked:-) ;;
            source:*|exempt:*)
                [[ $digest =~ ^[a-f0-9]{64}$ ]] || die "invalid payload digest for $nevra"
                payloads[$nevra]=$digest
                if [[ $kind == source ]]; then ((source+=1)); else ((exempt+=1)); fi
                ;;
            *) die "invalid RPM manifest entry for $nevra: $kind" ;;
        esac
        identities[$nevra]=$kind
    done < "$evidence/expected.tsv"
    for file in "$evidence/rpms/"*.rpm; do
        base=${file##*/}
        verify_header "$scratch/rpmdb" "$file"
        nevra=$(identity "$file")
        [[ ${identities[$nevra]+set} ]] || die "unexpected or duplicate RPM: $nevra"
        if [[ ${payloads[$nevra]+set} ]]; then
            actual=$(rpm2cpio "$file" | sha)
            [[ $actual == "${payloads[$nevra]}" ]] || die "payload changed for $nevra"
        fi
        printf 'rpm\t%s\t%s\t%s\n' "$base" "$nevra" "${identities[$nevra]}"
        packages[$base]=${identities[$nevra]}
        unset 'identities[$nevra]'
    done
    ((${#identities[@]} == 0)) || die "missing RPM(s): ${!identities[*]}"

    while IFS=$'\t' read -r kind base entry || [[ -n $kind ]]; do
        [[ $kind == module || $kind == pe ]] || die "invalid target type: $kind"
        [[ -n $base && ${packages[$base]:-} == repacked ]] || die "unexpected target RPM: $base"
        [[ $entry =~ ^(/[A-Za-z0-9_+@.:-]+)+$ && ! "$entry/" =~ /\.\.?/ ]] ||
            die "invalid payload path: $entry"
        target="$base:$entry"
        [[ ! ${targets[$target]+set} ]] || die "duplicate target: $target"
        targets[$target]=1
        verify_target "$kind" "$evidence/rpms/$base" "$entry" "$cert" "$scratch/member"
        printf '%s\t%s\t%s\n' "$kind" "$base" "$entry"
        if [[ $kind == module ]]; then ((modules+=1)); else ((images+=1)); fi
    done < "$evidence/targets.tsv"
    ((modules && images && source && exempt)) ||
        die "evidence must cover modules, PE images, source and exempt RPMs"
    printf 'passed: %s module, %s PE, %s source RPM, %s exempt RPM\n' \
        "$modules" "$images" "$source" "$exempt"
}

sign_requests() {
    local request=$1 reference=$2 work=$3 member
    verify_tool members "$request" "$work/members" > "$work/members.list"
    pesign_obs_sign -O -h sha256 --bulk-cpio "$request"
    while IFS= read -r member; do
        pesign_obs_sign -O -h sha256 "$work/members/$member"
    done < "$work/members.list"
    (
        cd -- "$work/members"
        sed 's/$/.sig/' "$work/members.list" | cpio --quiet -o -H newc > "$reference"
    )
}

baseline() {
    local report=$1 file base kind nevra digest revision sbverify
    local work="$workspace/baseline" private="$workspace/private"
    local package=obsr-pesign-fixture main=obsr-pesign-fixture-1-1.x86_64.rpm
    local request="$report/archive/$package.cpio.rsasign"
    local reference="$work/reference/$package.cpio.rsasign.sig"
    sbverify=$(command -v "${OBSR_PESIGN_SBVERIFY:-sbverify}") || die "sbverify is required"
    # shellcheck source-path=SCRIPTDIR
    # shellcheck source=pesign-sign.sh
    source "$here/pesign-sign.sh"
    mkdir -p -- "$(dirname -- "$report")"
    mkdir -- "$report"
    mkdir -p -- "$work/reference" "$private" "$report/archive" "$report/rpms"
    generate_project_key "$private" "$report"
    bash "$fixtures/round1.sh" "$report/_projectcert.crt" "$work/round1"
    cp -- "$work/round1/toolchain.tsv" "$report/toolchain.tsv"
    revision=$(pesign_obs_sign_version "$private")
    {
        printf 'git\tobs-sign\t%s\n' "${revision#obs-sign }"
        printf 'host-tool\t%s\t%s\n' "$("$sbverify" --version)" "$(sha < "$sbverify")"
    } >> "$report/toolchain.tsv"
    cp -- "$work/round1/other/$package.cpio.rsasign" "$request"
    with_signer "$private" sign_requests "$request" "$reference" "$work"
    verify_tool archive "$report/_projectcert.crt" "$request" "$request.sig" "$reference" \
        > "$report/archive/members.tsv"
    (
        cd -- "$report/archive"
        sha256sum -- "${request##*/}" "${request##*/}.sig" > sha256.txt
        awk -F '\t' '{ count[$2]++; bytes[$2]+=$3 }
            END { for (kind in count) printf "%s\t%d\t%.0f\n", kind, count[kind], bytes[kind] }' \
            members.tsv | sort > totals.tsv
    )

    bash "$fixtures/round2.sh" "$work/round1" "$request.sig" "$work/round2"
    cp -- "$work/round2/round2.log" "$report/round2.log"
    tail -n +2 "$work/round2/toolchain.tsv" >> "$report/toolchain.tsv"
    for file in "$work/round1/rpms/"*.rpm; do
        base=${file##*/}
        digest=-
        case "$base" in
            "$main") kind=repacked ;;
            *.src.rpm|*.nosrc.rpm) kind=source ;;
            "$package"-pass-*.rpm) kind=exempt ;;
            *) die "unexpected input fixture RPM: $base" ;;
        esac
        if [[ $kind != repacked ]]; then
            cmp -- "$file" "$work/round2/rpms/$base"
            digest=$(rpm2cpio "$file" | sha)
        fi
        nevra=$(identity "$file")
        printf '%s\t%s\t%s\n' "$kind" "$nevra" "$digest"
    done > "$report/expected.tsv"
    printf 'module\t%s\t/usr/lib/obsr-pesign/fixture.ko.xz\npe\t%s\t/usr/lib/obsr-pesign/fixture.efi\n' \
        "$main" "$main" > "$report/targets.tsv"
    for file in "$work/round2/rpms/"*.rpm; do
        cp -- "$file" "$report/rpms/"
    done
    sign_project_rpm "$private" "$report/rpms/"*.rpm
    verify_evidence "$report" "$workspace/verify" | tee "$report/verification.txt"
}

case "${1:-}:${#}" in
    baseline:2) baseline "$(realpath -m -- "$2")" ;;
    verify:2) verify_evidence "$(realpath -e -- "$2")" "$workspace/verify" ;;
    archive:4|archive:5) shift; verify_tool archive "$@" ;;
    *) die "usage: $0 baseline OUTPUT | verify EVIDENCE | archive CERT REQUEST SIGNATURE [REFERENCE]" ;;
esac
