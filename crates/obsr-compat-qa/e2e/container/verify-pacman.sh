#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C

if [[ $# != 3 ]]; then
    echo "usage: verify-pacman.sh {v1|v2|withdrawn} URL FINGERPRINT" >&2
    exit 2
fi
phase=$1
url=${2%/}
fingerprint=${3^^}
repo=obsr-e2e_arch

die() { printf '%s: %s\n' "$phase" "$*" >&2; exit 1; }
equal() { [[ $1 == "$2" ]] || die "$3: expected '$2', got '$1'"; }

packages=(obsr-lib obsr-data)
case $phase in
    v1) version=1.0; packages+=(obsr-app) ;;
    v2) version=2.0; packages+=(obsr-app) ;;
    withdrawn) version=2.0 ;;
    *) die "unknown phase" ;;
esac
[[ $url == https://* ]] || die "repository URL must use HTTPS"
[[ $fingerprint =~ ^([0-9A-F]{40}|[0-9A-F]{64})$ ]] || die "expected a full project fingerprint"

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
trap 'printf "%s: verification failed at line %s\n" "$phase" "$LINENO" >&2' ERR
verified=$scratch/verified
gpg_home=$scratch/gpg
pacman_home=$scratch/pacman-key
mkdir "$verified"
mkdir -m 700 "$gpg_home" "$pacman_home"

primary_fingerprint() {
    gpg --homedir "$gpg_home" --batch --with-colons --show-keys "$1" |
        awk -F: '
            $1 == "pub" { keys++; primary = 1 }
            $1 == "fpr" && primary { fingerprint = $10; primary = 0 }
            END { if (keys != 1 || !fingerprint) exit 1; print fingerprint }
        '
}

check_key() {
    local actual
    actual=$(primary_fingerprint "$1") || return 1
    if [[ $actual != "$fingerprint" ]]; then
        echo "unexpected primary fingerprint: $actual" >&2
        return 1
    fi
}

verify_signature() {
    local object=$1 signature=$2
    if [[ ! -f $signature ]]; then
        echo "missing detached signature: ${signature##*/}" >&2
        return 1
    fi
    if ! gpg --homedir "$gpg_home" --batch --no-auto-key-retrieve \
        --status-fd 1 --verify "$signature" "$object" > "$scratch/gpg.status" 2>&1 ||
        ! awk -v fingerprint="$fingerprint" '
            $1 == "[GNUPG:]" && $2 == "VALIDSIG" {
                ++valid; match_key += ($3 == fingerprint || $12 == fingerprint)
            }
            END { exit !(valid == 1 && match_key == 1) }
        ' "$scratch/gpg.status"
    then
        echo "invalid signature for ${object##*/}" >&2
        cat "$scratch/gpg.status" >&2
        return 1
    fi
}

http_status() {
    curl -q --silent --show-error --connect-timeout 10 --max-time 30 \
        --cacert ca.pem --output "$2" --write-out '%{http_code}' "$url/$1"
}

fetch() {
    local status
    status=$(http_status "$1" "$verified/$1")
    equal "$status" 200 "$1 HTTP status"
}

sha256() {
    local digest
    digest=$(sha256sum -- "$1") || return 1
    printf '%s\n' "${digest%% *}"
}

# The pinned base image has coreutils, not diffutils.
same_bytes() {
    local expected actual
    expected=$(sha256 "$1")
    actual=$(sha256 "$2")
    equal "$actual" "$expected" "$2 versus $1"
}

section() {
    awk -v tag="%$1%" '$0 == tag { reading = 1; next } !NF { reading = 0 } reading' "$2"
}

pkginfo() {
    awk -v field="$1 = " 'index($0, field) == 1 { print substr($0, length(field) + 1) }' "$2"
}

index_members() {
    bsdtar -tf "$1" | sed '/\/$/d'
}

pacman --version | sed -n '/Pacman v/p'
gpg --version | sed -n '1p'
check_key project.asc
gpg --homedir "$gpg_home" --batch --import project.asc
fetch "$repo.key"
check_key "$verified/$repo.key"
echo "Pinned project key: $fingerprint"

# libalpm uses the image's trust store, independent of curl --cacert above.
install -m 644 ca.pem /etc/ca-certificates/trust-source/anchors/obsr-e2e.pem
update-ca-trust extract
pacman-key --gpgdir "$pacman_home" --init
pacman-key --gpgdir "$pacman_home" --add project.asc
pacman-key --gpgdir "$pacman_home" --lsign-key "$fingerprint"

image_local=/var/lib/pacman/local

new_client() {
    local dir=$scratch/$1 server=$2
    mkdir -p "$dir/db/sync" "$dir/cache"
    # Extracting package metadata can replace a symlink in the local DB path.
    # Copy the version marker and installed dependencies into a private database.
    cp -a -- "$image_local" "$dir/db/local"
    cat > "$dir/pacman.conf" <<EOF
[options]
Architecture = x86_64
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
DBPath = $dir/db
CacheDir = $dir/cache
GPGDir = $pacman_home
LogFile = $dir/pacman.log

[$repo]
Server = $server
EOF
}

describe_local_db() {
    local path=$1 marker=$1/ALPM_DB_VERSION
    stat -c '%N (%F, device %d, inode %i)' -- "$path"
    if [[ -L $path ]]; then
        stat -Lc 'Target: %F, device %d, inode %i' -- "$path"
    fi
    if [[ -r $marker ]]; then
        printf '%s bytes (hex): ' "$marker"
        od -An -tx1 -- "$marker"
        sha256sum -- "$marker"
    else
        printf '%s is missing or unreadable\n' "$marker"
    fi
} >&2

client() {
    local name=$1 status
    shift
    printf 'pacman (%s) %s\n' "$name" "$*" >&2
    if pacman --config "$scratch/$name/pacman.conf" --noconfirm "$@"; then
        return 0
    else
        status=$?
    fi
    if [[ $1 == -Q* ]]; then
        describe_local_db "$scratch/$name/db/local"
        describe_local_db "$image_local"
    fi
    return "$status"
}

expect_failure() {
    local label=$1 reason=$2
    shift 2
    if "$@" > "$scratch/rejection" 2>&1; then
        die "$label unexpectedly succeeded"
    fi
    if ! grep -Eq -- "$reason" "$scratch/rejection"; then
        cat "$scratch/rejection" >&2
        die "$label failed without the expected reason: $reason"
    fi
    printf 'Rejected (%s): ' "$label"
    grep -Em1 -- "$reason" "$scratch/rejection"
}

assert_uninstalled() {
    local profile=$1 installed name
    if [[ $profile == image ]]; then
        if ! installed=$(pacman -Qq); then
            describe_local_db "$image_local"
            die "cannot query the image's local package database"
        fi
    else
        installed=$(client "$profile" -Qq) || die "cannot query $profile's local package database"
    fi
    for name in obsr-lib obsr-data obsr-app; do
        if grep -Fxq "$name" <<< "$installed"; then
            die "$name is unexpectedly installed in $profile"
        fi
    done
}

assert_uninstalled image
new_client live "$url"

if [[ $phase == v2 ]]; then
    # Inject the actual v1 sync database and signature into an otherwise empty
    # client cache. Do not contact the live database until the stale install.
    verify_signature pacman-v1.db pacman-v1.db.sig
    cp pacman-v1.db "$scratch/live/db/sync/$repo.db"
    cp pacman-v1.db.sig "$scratch/live/db/sync/$repo.db.sig"
    index_members pacman-v1.db > "$scratch/stale-members"
    stale_reason='invalid or corrupted package \((PGP signature|checksum)\)'
    while IFS= read -r member; do
        bsdtar -xOf pacman-v1.db "$member" > "$scratch/stale-desc"
        old_name=$(section FILENAME "$scratch/stale-desc")
        [[ $old_name =~ ^obsr-(app|lib|data)-[0-9.]+-[0-9.]+-(any|x86_64)\.pkg\.tar\.zst$ ]] ||
            die "invalid filename in the v1 database: $old_name"
        status=$(http_status "$old_name" "$scratch/stale-body")
        case $status in
            404)
                echo "Stale reference: $old_name (HTTP 404)"
                stale_reason+="|failed retrieving file '${old_name//./[.]}' .*error: 404"
                ;;
            200)
                [[ $(sha256 "$scratch/stale-body") != "$(section SHA256SUM "$scratch/stale-desc")" ]] ||
                    die "v1 payload still served for $old_name"
                section PGPSIG "$scratch/stale-desc" | base64 --decode > "$scratch/stale.sig"
                expect_failure "v1 signature for $old_name over live bytes" '^\[GNUPG:\] BADSIG ' \
                    verify_signature "$scratch/stale-body" "$scratch/stale.sig"
                # libcurl can enforce the signed CSIZE before pacman sees the bytes.
                if [[ $(stat -c %s "$scratch/stale-body") -gt $(section CSIZE "$scratch/stale-desc") ]]; then
                    stale_reason+="|failed retrieving file '${old_name//./[.]}' .*Maximum file size exceeded"
                fi
                ;;
            *) die "unexpected HTTP $status for stale reference $old_name" ;;
        esac
    done < "$scratch/stale-members"
    expect_failure "v1 sync database against v2" "$stale_reason" client live -S obsr-app
    assert_uninstalled live
    # A failed transaction can leave some downloads behind. Force both the
    # next index sync and the package fetch to use only current server bytes.
    rm -rf -- "$scratch/live/cache"
    mkdir "$scratch/live/cache"
fi

for suffix in db files; do
    short=$repo.$suffix
    long=$short.tar.gz
    for name in "$short" "$short.sig" "$long" "$long.sig"; do
        fetch "$name"
    done
    same_bytes "$verified/$short" "$verified/$long"
    same_bytes "$verified/$short.sig" "$verified/$long.sig"
    verify_signature "$verified/$short" "$verified/$short.sig"
done

db=$verified/$repo.db
files=$verified/$repo.files
if [[ $phase == withdrawn ]]; then
    verify_signature pacman-v2.db pacman-v2.db.sig
    verify_signature pacman-v2.files pacman-v2.files.sig
    index_members pacman-v2.db > "$scratch/v2-members"
    app_member=$(grep -E '^obsr-app-[^/]+/desc$' "$scratch/v2-members")
    bsdtar -xOf pacman-v2.db "$app_member" > "$scratch/withdrawn-desc"
    app_file=$(section FILENAME "$scratch/withdrawn-desc")
    [[ $app_file =~ ^obsr-app-1\.0-[0-9.]+-x86_64\.pkg\.tar\.zst$ ]] ||
        die "invalid app filename in the v2 database: $app_file"
    for name in "$app_file" "$app_file.sig"; do
        equal "$(http_status "$name" /dev/null)" 404 "withdrawn $name HTTP status"
    done
fi

declare -A hashes filenames versions
while IFS=$'\t' read -r digest name extra; do
    [[ $digest =~ ^[0-9a-f]{64}$ && -z $extra ]] || die "invalid expected.tsv row"
    [[ $name =~ ^(obsr-(lib|data|app))-([0-9]+\.[0-9]+)-([0-9]+(\.[0-9]+)?)-(x86_64|any)\.pkg\.tar\.zst(\.sig)?$ ]] ||
        die "invalid expected artifact: $name"
    package=${BASH_REMATCH[1]}
    upstream=${BASH_REMATCH[3]}
    release=${BASH_REMATCH[4]}
    arch=${BASH_REMATCH[6]}
    [[ ! -v hashes[$name] ]] || die "duplicate expected artifact: $name"
    hashes[$name]=$digest
    [[ $name != *.sig ]] || continue
    [[ ! -v filenames[$package] ]] || die "multiple artifacts for $package"
    wanted_version=$version
    wanted_arch=x86_64
    case $package in
        obsr-app) wanted_version=1.0; [[ $phase != withdrawn ]] || die "app still in manifest" ;;
        obsr-data) wanted_arch=any ;;
    esac
    equal "$upstream" "$wanted_version" "$package upstream version"
    equal "$arch" "$wanted_arch" "$package architecture"
    filenames[$package]=$name
    versions[$package]=$upstream-$release
done < expected.tsv
equal "${#hashes[@]}" "$((${#packages[@]} * 2))" "artifact count"

: > "$scratch/db-members.expected"
: > "$scratch/files-members.expected"
for package in "${packages[@]}"; do
    name=${filenames[$package]:?missing expected package $package}
    path=$verified/$name
    for artifact in "$name" "$name.sig"; do
        fetch "$artifact"
        equal "$(sha256 "$verified/$artifact")" "${hashes[$artifact]:?missing build digest}" \
            "$artifact versus build output"
    done
    verify_signature "$path" "$path.sig"
    entry=$package-${versions[$package]}
    printf '%s/desc\n' "$entry" >> "$scratch/db-members.expected"
    printf '%s/desc\n%s/files\n' "$entry" "$entry" >> "$scratch/files-members.expected"
    bsdtar -xOf "$db" "$entry/desc" > "$scratch/desc"
    bsdtar -xOf "$files" "$entry/desc" > "$scratch/files-desc"
    same_bytes "$scratch/desc" "$scratch/files-desc"
    desc=$scratch/desc
    equal "$(section FILENAME "$desc")" "$name" "$package indexed filename"
    equal "$(section SHA256SUM "$desc")" "${hashes[$name]}" "$package indexed SHA-256"
    equal "$(section CSIZE "$desc")" "$(stat -c %s "$path")" "$package compressed size"
    section PGPSIG "$desc" | base64 --decode > "$scratch/embedded.sig"
    same_bytes "$scratch/embedded.sig" "$path.sig"

    bsdtar -tf "$path" > "$scratch/archive-paths"
    info_member=$(grep -Ex '(\./)?\.PKGINFO' "$scratch/archive-paths")
    bsdtar -xOf "$path" "$info_member" > "$scratch/pkginfo"
    info=$scratch/pkginfo
    arch=${name##*-}
    arch=${arch%.pkg.tar.zst}
    equal "$(pkginfo pkgname "$info")" "$package" ".PKGINFO name"
    equal "$(pkginfo pkgver "$info")" "${versions[$package]}" "$package .PKGINFO version"
    equal "$(pkginfo arch "$info")" "$arch" "$package .PKGINFO architecture"
    equal "$(section NAME "$desc")" "$package" "indexed name"
    equal "$(section VERSION "$desc")" "${versions[$package]}" "$package indexed version"
    equal "$(section ARCH "$desc")" "$arch" "$package indexed architecture"
    equal "$(section ISIZE "$desc")" "$(pkginfo size "$info")" "$package installed size"
    dependencies=$(pkginfo depend "$info")
    equal "$(section DEPENDS "$desc")" "$dependencies" "$package indexed dependencies"
    if [[ $package == obsr-app ]]; then
        equal "$(sort <<< "$dependencies")" $'obsr-data\nobsr-lib' \
            "$package x86_64 dependencies"
    fi

    bsdtar -xOf "$files" "$entry/files" > "$scratch/files-entry"
    section FILES "$scratch/files-entry" | sort > "$scratch/$package.paths"
    sed -E 's@^\./@@; /^(\.(PKGINFO|BUILDINFO|MTREE|INSTALL|CHANGELOG))?$/d' \
        "$scratch/archive-paths" | sort > "$scratch/archive-payload"
    same_bytes "$scratch/archive-payload" "$scratch/$package.paths"
    case $package in
        obsr-app) required=(usr/bin/obsr-app) ;;
        obsr-lib) required=(usr/lib/libobsr.so usr/include/obsr.h) ;;
        obsr-data) required=(usr/share/obsr/data) ;;
    esac
    for file in "${required[@]}"; do
        grep -Fxq "$file" "$scratch/$package.paths" || die "$package missing $file"
    done
done
for suffix in db files; do
    index_members "$verified/$repo.$suffix" | sort > "$scratch/$suffix-members.actual"
    sort "$scratch/$suffix-members.expected" | same_bytes - "$scratch/$suffix-members.actual"
done

if [[ $phase == v1 ]]; then
    # Reproduce isolated failures using copies of successful downloads. -U
    # exercises the standalone signature, which -S may skip in favor of %PGPSIG%.
    badsig='^\[GNUPG:\] BADSIG '
    pacman_badsig='signature .* is invalid|invalid or corrupted (database|package) \(PGP signature\)'
    for item in "$repo.db" "$repo.files" "${filenames[@]}"; do
        for damage in payload missing-signature wrong-signature; do
            name=$item-$damage
            mirror=$scratch/$name/mirror
            new_client "$name" "file://$mirror"
            mkdir "$mirror"
            cp "$verified/$item" "$verified/$item.sig" "$mirror/"
            object=$mirror/$item
            signature=$object.sig
            reason=$badsig
            native_reason=$pacman_badsig
            case $item in
                "$repo.db") command=(-Syy); other=$repo.files ;;
                "$repo.files") command=(-Fyy); other=$repo.db ;;
                *) command=(-U "$object"); other=$repo.db ;;
            esac
            case $damage in
                payload)
                    # Corrupt the format magic without changing the download
                    # size, so the native check reaches signature validation.
                    printf '\0' | dd of="$object" bs=1 count=1 conv=notrunc status=none
                    if [[ $item == *.pkg.tar.zst ]]; then
                        cp "$db" "$db.sig" "$scratch/$name/db/sync/"
                        for package in "${packages[@]}"; do
                            file=${filenames[$package]}
                            if [[ $file == "$item" ]]; then
                                command=(-S "$package")
                            else
                                ln -s "$verified/$file" "$verified/$file.sig" "$mirror/"
                            fi
                        done
                    fi
                    ;;
                missing-signature)
                    rm "$signature"
                    reason='^missing detached signature: '
                    native_reason="missing (required )?signature|failed retrieving file '$item\\.sig'"
                    ;;
                wrong-signature) cp "$verified/$other.sig" "$signature" ;;
            esac
            expect_failure "$name detached verification" "$reason" verify_signature "$object" "$signature"
            expect_failure "$name with pacman" "$native_reason" client "$name" "${command[@]}"
            assert_uninstalled "$name"
        done
    done

    replacement=$scratch/replacement
    mkdir -m 700 "$replacement"
    gpg --homedir "$replacement" --batch --passphrase '' \
        --quick-generate-key 'OBSR QA replacement key' ed25519 sign 0
    gpg --homedir "$replacement" --batch --armor --export > "$scratch/replacement.asc"
    expect_failure "replacement publication key" '^unexpected primary fingerprint: ' \
        check_key "$scratch/replacement.asc"
    assert_uninstalled live
fi

client live -Syy
client live -Fy
for suffix in db files; do
    same_bytes "$verified/$repo.$suffix" "$scratch/live/db/sync/$repo.$suffix"
    same_bytes "$verified/$repo.$suffix.sig" "$scratch/live/db/sync/$repo.$suffix.sig"
done
for package in "${packages[@]}"; do
    client live -Flq "$repo/$package" | sort | same_bytes "$scratch/$package.paths" -
done

if [[ $phase == withdrawn ]]; then
    expect_failure "withdrawn app file listing" "package '(.*/)?obsr-app' was not found" \
        client live -Fl obsr-app
    expect_failure "withdrawn app install" 'target not found: obsr-app' client live -S obsr-app
    assert_uninstalled live
    client live -S obsr-lib obsr-data
else
    # Install only the application explicitly so its architecture-specific
    # dependencies must be resolved and installed by the native client.
    client live -S obsr-app
    output=$(/usr/bin/obsr-app)
    equal "$output" "compiled=$version runtime=$version" "application output"
    echo "expected: compiled=$version runtime=$version; observed: $output"
fi
for package in "${packages[@]}"; do
    installed=$(client live -Q "$package")
    equal "$installed" "$package ${versions[$package]}" "installed version"
    echo "installed: $installed"
    client live -Qlq "$package" | sed 's@^/@@' | sort | same_bytes "$scratch/$package.paths" -
    name=${filenames[$package]}
    same_bytes "$verified/$name" "$scratch/live/cache/$name"
done
equal "$(< /usr/share/obsr/data)" "$version" "installed split data"

# Persist only the indexes that a subsequent phase needs, no package cache.
case $phase in
    v1)
        cp "$scratch/live/db/sync/$repo.db" pacman-v1.db
        cp "$scratch/live/db/sync/$repo.db.sig" pacman-v1.db.sig
        ;;
    v2)
        for suffix in db files; do
            cp "$scratch/live/db/sync/$repo.$suffix" "pacman-v2.$suffix"
            cp "$scratch/live/db/sync/$repo.$suffix.sig" "pacman-v2.$suffix.sig"
        done
        ;;
esac
echo "$phase: repository verified and native pacman checks completed"
