#!/usr/bin/env bash
set +x
set -euo pipefail
shopt -s nullglob dotglob
umask 077
export LC_ALL=C

leap=openSUSE:Leap:16.0
base=$leap:Base
home=home:admin
repo=/build/$base/standard/x86_64/_repository
api=${OBSR_SEED_API:-http://obsr-api.obsr-staging.svc:8080}
issuer=${OBSR_SEED_ISSUER:-http://keycloak-obsr-staging.obsr-staging.svc:8080/realms/obsr-staging}
upstream=${OBSR_SEED_UPSTREAM:-https://downloadcontentcdn.opensuse.org}
obs_upstream=${OBSR_SEED_OBS_UPSTREAM:-https://api.opensuse.org}
obs_repository=public/build/SUSE:SLFO:1.2/standard/x86_64/_repository
secret_file=${OBSR_SEED_SECRET_FILE:-/etc/obsr-seed-oidc/client-secret}
data=${OBSR_SEED_DATA_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)}

die() {
    printf 'seed: %s\n' "$*" >&2
    exit 1
}

changes=0
changed() {
    printf 'seed: %s\n' "$*"
    ((changes += 1))
}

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

api_request() {
    local method=$1 path=$2
    shift 2
    if (( SECONDS >= refresh_at )); then
        authenticate
    fi
    exchange "$method $path" "$response" --header "@$authorization" \
        --request "$method" "$@" "${api%/}$path"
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

ensure_signing_key() {
    if ! probe "/source/$1/_pubkey"; then
        write_api POST "/source/$1?cmd=createkey"
        changed "created signing key for $1"
    fi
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

seed_base() {
    ensure_project "$base" "$data/base.xml"
    # GET _config returns empty for both a missing config and a saved deletion.
    # The _project history distinguishes those states, including on restart.
    if ! has_history "/source/$base/_project"; then
        put "/source/$base/_config" text/plain "$data/prjconf"
        changed "created configuration for $base"
    fi

    local name path sha extra origin file missing=0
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
        ' "$response" > "$work/present" || die 'invalid base repository listing'
        while IFS= read -r name; do present[$name]=1; done < "$work/present"
    fi
    mkdir -- "$work/base"
    while read -r name path sha extra || [[ -n $name ]]; do
        [[ -n $name && $name != \#* ]] || continue
        [[ $name =~ ^[a-zA-Z0-9._+-]+$ && -n $path && -n $sha && -z $extra ]] ||
            die 'invalid base.lock entry'
        if [[ $path == "$obs_repository/"* ]]; then
            [[ $path == "$obs_repository/$name.rpm" ]] || die 'invalid base.lock OBS path'
            origin=$obs_upstream
        else
            validate_cdn_path "$path"
            origin=$upstream
        fi
        [[ ! ${present[$name]+yes} ]] || continue
        file=${path##*/}
        download "$origin" "$path" "$sha" "$work/base/$file"
        present[$name]=1
        printf '%s\0' "$file" >> "$work/missing"
        ((missing += 1))
    done < "$data/base.lock"
    if (( missing > 0 )); then
        (cd -- "$work/base" && cpio -o -0 -H newc) < "$work/missing" \
            > "$work/base.cpio" 2>/dev/null || die 'cannot create repository archive'
        authenticate
        put "$repo/base.cpio" application/octet-stream "$work/base.cpio"
        changed "imported $missing base RPM(s)"
    fi
    rm -rf -- "$work/base" "$work/base.cpio"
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

authenticate
seed_base
authenticate
ensure_project "$leap" "$data/leap.xml"
ensure_signing_key "$leap"
ensure_project "$home" "$data/home.xml"
ensure_signing_key "$home"
for package in glibc kernel zlib gawk hello; do
    authenticate
    seed_package "$package"
done
if (( changes == 0 )); then
    printf 'seed: no changes; all seed data already present\n'
fi
