#!/usr/bin/env bash
set +x
set -euo pipefail
shopt -s nullglob dotglob
umask 077
export LC_ALL=C

slfo=SUSE:SLFO:1.2
backports=openSUSE:Backports:SLE-16.0
leap=openSUSE:Leap:16.0
home=home:admin
staging_api=http://obsr-api.obsr-staging.svc:8080
api=${OBSR_SEED_API:-$staging_api}
issuer=${OBSR_SEED_ISSUER:-http://keycloak-obsr-staging.obsr-staging.svc:8080/realms/obsr-staging}
upstream=${OBSR_SEED_UPSTREAM:-https://downloadcontentcdn.opensuse.org}
obs_upstream=${OBSR_SEED_OBS_UPSTREAM:-https://api.opensuse.org}
secret_file=${OBSR_SEED_SECRET_FILE:-/etc/obsr-seed-oidc/client-secret}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
data=${OBSR_SEED_DATA_DIR:-$script_dir}

die() {
    printf 'seed: %s\n' "$*" >&2
    exit 1
}

changes=0
changed() {
    printf 'seed: %s\n' "$*"
    ((changes += 1))
}

case "$#:$*" in
    '0:') mode=seed ;;
    '2:--init-pesign --exclusive-write-window') mode=init ;;
    '2:--supplement-pesign --exclusive-write-window') mode=supplement ;;
    *) die 'usage: seed.sh OR seed.sh {--init-pesign|--supplement-pesign} --exclusive-write-window' ;;
esac

api_flags=()
if [[ $mode != seed ]]; then
    [[ ${api%/} == "$staging_api" ]] ||
        die 'pesign key initialization requires the Staging in-cluster API'
    api_flags=(--noproxy '*')
fi

[[ -r $secret_file && -s $secret_file ]] || die 'missing OIDC client secret file'
work=$(mktemp -d "${TMPDIR:-/tmp}/obsr-seed.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
response=$work/response
authorization=$work/authorization
refresh_at=0
curl_flags=(--disable --silent --globoff --proto '=http,https' --max-redirs 0
    --connect-timeout 15 --write-out '%{http_code}')

exchange() {
    local label=$1 output=$2
    shift 2
    status=$(curl "${curl_flags[@]}" --output "$output" "$@") ||
        die "$label: transfer failed"
}

require_success() {
    [[ $status == 2[0-9][0-9] ]] || die "$1: HTTP $status"
}

authenticate() {
    local secret ttl started=$SECONDS
    secret=$(<"$secret_file")
    [[ -n $secret ]] || die 'empty OIDC client secret'
    # Bash's printf builtin feeds the secret to curl via stdin, not argv.
    printf '%s' "$secret" | (
        exchange 'OIDC token' "$response" \
            --data 'grant_type=client_credentials&client_id=obsr-staging-seed' \
            --data-urlencode 'client_secret@-' \
            "${issuer%/}/protocol/openid-connect/token"
        require_success 'OIDC token'
    ) || exit 1
    jq -er 'select((.token_type | ascii_downcase) == "bearer")
        | .access_token | strings
        | select(test("\\A[A-Za-z0-9._~+/-]+=*\\z"))
        | "Authorization: Bearer " + .
    ' "$response" > "$authorization" 2>/dev/null || die 'invalid OIDC token response'
    ttl=$(jq -er '.expires_in | numbers | select(. > 0 and . <= 2147483647 and . == floor)' \
        "$response" 2>/dev/null) || die 'invalid OIDC token lifetime'
    # API authentication occurs at request ingress, not while streaming a
    # body. Refresh before later calls if a long upload consumed the lifetime.
    refresh_at=$((started + ttl - (ttl < 120 ? ttl / 4 : 30)))
    rm -- "$response"
}

api_exchange() {
    local method=$1 path=$2
    shift 2
    if (( SECONDS >= refresh_at )); then
        authenticate
    fi
    status=$(curl "${curl_flags[@]}" "${api_flags[@]}" --output "$response" --header "@$authorization" \
        --request "$method" "$@" "${api%/}$path")
}

api_request() {
    api_exchange "$@" || die "$1 $2: transfer failed"
}

probe() {
    api_request GET "$1"
    [[ $status != 404 ]] || return 1
    require_success "GET $1"
}

write_api() {
    local method=$1 path=$2
    shift 2
    api_request "$method" "$path" "$@"
    require_success "$method $path"
}

put() {
    write_api PUT "$1" --header "Content-Type: $2" --upload-file "$3"
}

ensure_project() {
    if ! probe "/source/$1/_meta"; then
        put "/source/$1/_meta" application/xml "$2"
        changed "created project $1"
    fi
}

ensure_layer() {
    local project=$1
    ensure_project "$project" "$2"
    # GET _config returns empty for both a missing config and a saved deletion.
    # The _project history distinguishes those states, including on restart.
    if ! has_history "/source/$project/_project"; then
        put "/source/$project/_config" text/plain "$3"
        changed "created configuration for $project"
    fi
}

ensure_home_signing_key() {
    if ! probe "/source/$home/_pubkey"; then
        write_api POST "/source/$home?cmd=createkey"
        changed "created signing key for $home"
    fi
}

read_pesign_report() {
    local report fields
    report=$(bash "$script_dir/pesign-preflight.sh") || die "pesign preflight failed for $leap"
    fields=$(jq -er '[.status, (.fingerprint // "-"), (.certificate_sha256 // "-")] | join(" ")' \
        <<< "$report") || die 'could not read pesign preflight report'
    read -r pesign_status pesign_fingerprint pesign_digest <<< "$fields"
}

read_leap_keyinfo() {
    local info
    api_request GET "/source/$leap/_keyinfo"
    require_success "GET /source/$leap/_keyinfo"
    # Recognize the OBS API's serialized keyinfo subset, not XML supplied by
    # a caller. Do not accept extra root elements, attributes or pubkeys.
    info=$(jq -Rser '
        if test("\\A\\s*<keyinfo\\s*(?:/>|>\\s*</keyinfo>)\\s*\\z") then
            "- -"
        else
            capture("\\A\\s*<keyinfo(?: project=\"(?<owner>[A-Za-z0-9_:.-]+)\")?\\s*>\\s*<pubkey(?<attrs>(?:\\s+[a-z_]+=\"[^\"<>]*\")+)\\s*>[^<>]*</pubkey>\\s*</keyinfo>\\s*\\z")
            | .owner as $owner
            | [.attrs | scan("\\sfingerprint=\"([^\"]*)\"") | .[0]] as $fingerprints
            | select(($fingerprints | length) == 1)
            | ($fingerprints[0] | ascii_upcase | gsub(" "; "")) as $fp
            | select($fp | test("\\A(?:[0-9A-F]{40}|[0-9A-F]{64})\\z"))
            | "\($owner // "-") \($fp)"
        end
    ' "$response" 2>/dev/null) || die "invalid _keyinfo for $leap"
    read -r key_owner key_fingerprint <<< "$info"
}

ensure_leap_pesign_key() {
    local target=/source/$leap expected=- created=false
    local pesign_status pesign_fingerprint pesign_digest key_owner key_fingerprint
    local create_result='' attempt
    probe "$target/_meta" || die "missing target project $leap"
    read_pesign_report
    if [[ $pesign_status == missing-own-key ]]; then
        read_leap_keyinfo
        case "$key_owner" in
            -|openSUSE|openSUSE:Leap) ;;
            *) die "_keyinfo ownership disagrees with the pesign preflight for $leap" ;;
        esac
        # createkey can rotate a key. Recheck the authoritative store after
        # the API lineage read and issue one POST under the exclusive window.
        read_pesign_report
        [[ $pesign_status == missing-own-key ]] || die "key changed before createkey for $leap"
        if api_exchange POST "$target?cmd=createkey" --max-time 60; then
            case "$status" in
                2[0-9][0-9]) ;;
                5[0-9][0-9]) create_result="HTTP $status" ;;
                *) die "POST $target?cmd=createkey: HTTP $status" ;;
            esac
        else
            create_result='response lost'
        fi
        created=true
        read_pesign_report
        if [[ $pesign_status == missing-own-key ]]; then
            die "createkey for $leap has no confirmed result${create_result:+ ($create_result)}; not retrying"
        fi
    fi

    expected=$pesign_fingerprint
    for ((attempt = 1; attempt <= 6; attempt++)); do
        [[ $pesign_status == missing-certificate ]] || break
        # The only allowed recovery for an existing key is the signer's
        # normal certificate backfill. Retain the exact key across polls.
        sleep 5
        read_pesign_report
        [[ $pesign_fingerprint == "$expected" ]] || die "key changed during pesign preflight for $leap"
    done
    [[ $pesign_status == ready ]] || die "certificate backfill did not complete for $leap"
    if "$created"; then
        read_leap_keyinfo
        [[ $key_owner == "$leap" && $key_fingerprint == "$expected" ]] ||
            die "_keyinfo ownership or fingerprint disagrees after createkey for $leap"
        changed "created signing key for $leap"
    fi
    printf 'seed: pesign ready for %s fingerprint=%s certificate_sha256=%s\n' \
        "$leap" "$pesign_fingerprint" "$pesign_digest"
}

has_history() {
    local path=$1 seen
    api_request GET "$path/_history?limit=1"
    require_success "GET $path/_history"
    # Read only OBS's wire tags, not commented text or revision field values.
    seen=$(awk -v RS='<' '
        /^revisionlist([[:space:]\/>])/ { root = 1 }
        /^revision([[:space:]\/>])/ { found = 1 }
        END { if (!root) exit 1; print found + 0 }
    ' "$response") || die "invalid revision history for $path"
    [[ $seen == 1 ]]
}

validate_cdn_path() {
    local path=$1
    [[ $path =~ ^([a-zA-Z0-9._+~-]+/)*[a-zA-Z0-9._+~-]+\.rpm$ &&
        /$path/ != */../* && /$path/ != */./* && $path != public/* ]] ||
        die 'invalid locked CDN RPM path'
}

download() {
    local origin=$1 path=$2 sha=$3 output=$4
    [[ $sha =~ ^[a-f0-9]{64}$ ]] || die 'invalid locked RPM checksum'
    exchange "download $path" "$output" -- "${origin%/}/$path"
    require_success "download $path"
    printf '%s  %s\n' "$sha" "$output" | sha256sum -c - >/dev/null ||
        die "sha256 mismatch for $path"
}

prepare_binary_locks() {
    local owner name path sha extra
    while read -r owner name path sha extra || [[ -n $owner ]]; do
        [[ -n $owner && $owner != \#* ]] || continue
        case "$owner" in
            "$slfo"|"$backports") ;;
            *) die 'invalid base.lock owner' ;;
        esac
        [[ $name =~ ^[a-zA-Z0-9._+-]+$ && $sha =~ ^[a-f0-9]{64}$ && -z $extra ]] ||
            die 'invalid base.lock entry'
        [[ $path == "public/build/$owner/standard/x86_64/_repository/$name.rpm" ]] ||
            die 'invalid base.lock OBS path'
        printf '%s %s\n' "$name" "$sha" >> "$work/$owner.lock"
    done < "$data/base.lock"
}

seed_binaries() {
    local project=$1 repo=/build/$1/standard/x86_64/_repository lock=$work/$1.lock
    [[ -f $lock ]] || return 0

    local name sha file missing=0
    local -A present=()
    if probe "$repo"; then
        # Direct uploads use their RPM filenames; build results use NAME.rpm.
        awk -v RS='<' '
            /^binarylist([[:space:]\/>])/ { root = 1 }
            /^binary[[:space:]]/ && match($0, /[[:space:]]filename="[A-Za-z0-9._+~-]+\.rpm"/) {
                file = substr($0, RSTART, RLENGTH)
                sub(/^[^"]*"/, "", file)
                sub(/\.rpm"$/, "", file)
                print file
                if (sub(/-[^-]+-[^-]+\.(x86_64|noarch|i[3-6]86|aarch64|ppc64le|s390x|riscv64)$/, "", file))
                    print file
            }
            END { if (!root) exit 1 }
        ' "$response" > "$work/present" || die "invalid repository listing for $project"
        while IFS= read -r name; do present[$name]=1; done < "$work/present"
    fi
    while read -r name sha; do
        [[ ! ${present[$name]+yes} ]] || continue
        if (( missing == 0 )); then
            mkdir -- "$work/rpms"
        fi
        file=$name.rpm
        download "$obs_upstream" "public$repo/$file" "$sha" "$work/rpms/$file"
        present[$name]=1
        printf '%s\0' "$file" >> "$work/missing"
        ((missing += 1))
    done < "$lock"
    if (( missing > 0 )); then
        (cd -- "$work/rpms" && cpio -o -0 -H newc) < "$work/missing" \
            > "$work/base.cpio" 2>/dev/null || die 'cannot create repository archive'
        authenticate
        put "$repo/base.cpio" application/octet-stream "$work/base.cpio"
        changed "imported $missing RPM(s) into $project"
        rm -rf -- "$work/rpms" "$work/base.cpio" "$work/missing"
    fi
}

rpm_header_end() {
    local file=$1 start=$2 size=$3 count length end
    local -a bytes
    read -ra bytes <<< "$(od -An -tu1 -j "$start" -N 16 "$file")"
    (( ${#bytes[@]} == 16 && bytes[0] == 142 && bytes[1] == 173 &&
        bytes[2] == 232 && bytes[3] == 1 )) || return 1
    count=$((bytes[8] << 24 | bytes[9] << 16 | bytes[10] << 8 | bytes[11]))
    length=$((bytes[12] << 24 | bytes[13] << 16 | bytes[14] << 8 | bytes[15]))
    end=$((start + 16 + 16 * count + length))
    (( end < size )) || return 1
    printf '%s\n' "$end"
}

extract_srpm() {
    local file=$1 dest=$2 size start
    size=$(wc -c < "$file")
    [[ $(od -An -tx1 -N 4 "$file" | tr -d '[:space:]') == edabeedb ]] ||
        die 'invalid source RPM lead'
    start=$(rpm_header_end "$file" 96 "$size") || die 'invalid source RPM signature header'
    start=$(rpm_header_end "$file" "$(( (start + 7) / 8 * 8 ))" "$size") ||
        die 'invalid source RPM main header'
    mkdir -- "$dest"
    # The pinned SRPMs contain gzip newc payloads. Do not buffer the payload
    # or materialize a second copy of the archive.
    (
        cd -- "$dest"
        tail -c "+$((start + 1))" "$file" | gzip -dc | cpio -i
    ) 2>/dev/null || die 'cannot extract source RPM payload'
}

seed_package() {
    local package=$1 target=/source/$leap/$1
    local owner path sha spec extra keep='' file name attrs digest url
    if ! probe "$target/_meta"; then
        printf '<package name="%s" project="%s"><title>%s</title><description/></package>\n' \
            "$package" "$leap" "$package" > "$work/package.xml"
        put "$target/_meta" application/xml "$work/package.xml"
        changed "created package $leap/$package"
    fi
    if has_history "$target"; then
        return
    fi

    mkdir -- "$work/files"
    while read -r owner path sha spec extra || [[ -n $owner ]]; do
        [[ -n $owner && $owner != \#* ]] || continue
        [[ $owner == "$package" ]] || continue
        [[ -n $path && -n $sha && -n $spec && -z $extra ]] || die 'invalid sources.lock entry'
        if [[ $spec != - ]]; then
            [[ -z $keep && $spec == *.spec && $spec != */* ]] ||
                die "invalid locked recipe for $package"
            keep=$spec
        fi
        validate_cdn_path "$path"
        download "$upstream" "$path" "$sha" "$work/source.rpm"
        extract_srpm "$work/source.rpm" "$work/payload"
        rm -- "$work/source.rpm"
        for file in "$work/payload/"*; do
            name=${file##*/}
            [[ -f $file && ! -L $file && $name != .* && ! $name =~ [[:cntrl:]] ]] ||
                die "unexpected source RPM member for $package"
            [[ ! -e $work/files/$name ]] || die "duplicate source RPM member for $package"
            mv -- "$file" "$work/files/$name"
        done
        rmdir -- "$work/payload"
    done < "$data/sources.lock"
    [[ -n $keep && -f $work/files/$keep ]] || die "locked recipe missing for $package"

    authenticate
    printf '<directory>\n' > "$work/filelist"
    for file in "$work/files/"*; do
        name=${file##*/}
        [[ $name != *.spec || $name == "$keep" ]] || continue
        url=$(jq -nr --arg name "$name" '$name | @uri')
        attrs=$(jq -nr --arg name "$name" '$name | @html')
        digest=$(md5sum < "$file")
        put "$target/$url?rev=repository" application/octet-stream "$file"
        printf '  <entry name="%s" md5="%s"/>\n' "$attrs" "${digest%% *}" >> "$work/filelist"
    done
    printf '</directory>\n' >> "$work/filelist"
    write_api POST "$target?cmd=commitfilelist" --header 'Content-Type: application/xml' \
        --data-binary "@$work/filelist"
    # Missing blobs are reported as a 2xx directory with error="missing", not
    # as a committed revision.
    awk -v RS='<' '
        /^directory[[:space:]]/ && /[[:space:]]rev="[1-9][0-9]*"/ &&
            !/[[:space:]]error=/ { committed = 1 }
        END { exit !committed }
    ' "$response" || die "commitfilelist did not commit $package"
    changed "imported sources for $leap/$package"
    rm -rf -- "$work/files"
}

if [[ $mode == supplement ]]; then
    ensure_leap_pesign_key
    exit 0
fi

prepare_binary_locks
authenticate
ensure_layer "$slfo" "$data/slfo.xml" "$data/slfo.prjconf"
seed_binaries "$slfo"
ensure_layer "$backports" "$data/backports.xml" "$data/backports.prjconf"
seed_binaries "$backports"
ensure_layer "$leap" "$data/leap.xml" "$data/prjconf"
if [[ $mode == init ]]; then
    ensure_leap_pesign_key
fi
ensure_project "$home" "$data/home.xml"
ensure_home_signing_key
for package in glibc kernel zlib gawk hello; do
    authenticate
    seed_package "$package"
done
if (( changes == 0 )); then
    printf 'seed: no changes; all seed data already present\n'
fi
