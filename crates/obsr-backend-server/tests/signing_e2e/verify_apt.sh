#!/bin/sh
# In a disposable Debian 12 client, run:
# sh verify_apt.sh <asset-dir> <trusted-fingerprint> <alternate-fingerprint>
set -eu
export LC_ALL=C
assets=$(realpath "$1")
fingerprint=$(printf '%s' "$2" | tr '[:lower:]' '[:upper:]')
alternate_fingerprint=$(printf '%s' "$3" | tr '[:lower:]' '[:upper:]')
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
chmod 0755 "$scratch"
cp -R "$assets/repo" "$scratch/repo"
repo=$scratch/repo
export GNUPGHOME="$scratch/gnupg"
install -d -m 0700 "$GNUPGHOME"
. /etc/os-release
test "$ID:$VERSION_ID" = debian:12

fail() {
    echo "$*" >&2
    exit 1
}

reject() {
    diagnostic=$1
    shift
    if "$@" >"$scratch/rejection" 2>&1; then
        cat "$scratch/rejection" >&2
        fail "unexpected acceptance: $*"
    fi
    if ! grep -Eq "$diagnostic" "$scratch/rejection"; then
        cat "$scratch/rejection" >&2
        fail "wrong reason for rejecting $*: expected $diagnostic"
    fi
}

# gpgv in bookworm does not read armored keyrings. Decode the separately
# provisioned key; the repository's Release.key is never a trust root.
dearmor() {
    awk '/^$/ { body = 1; next } body && /^[A-Za-z0-9+/]/ { print }' "$1" |
        base64 -d
}

trusted=$scratch/trusted.asc
install -m 0644 "$assets/trusted.asc" "$trusted"
dearmor "$trusted" >"$scratch/trusted.gpg"
dearmor "$repo/Release.key" >"$scratch/published.gpg"
dearmor "$assets/alternate.asc" >"$scratch/alternate.gpg"
cmp "$scratch/trusted.gpg" "$scratch/published.gpg"

verify() {
    ring=$1
    signer=$2
    shift 2
    gpgv --status-fd 1 --keyring "$ring" "$@" >"$scratch/gpgv.status" || {
        cat "$scratch/gpgv.status" >&2
        return 1
    }
    grep -F "[GNUPG:] VALIDSIG $signer " "$scratch/gpgv.status"
}

echo "Verify both signatures and exact Release contents"
# Bookworm's gpgv emits the framing newline, even though it is outside the
# cleartext signature's digest. No other additions or changes are allowed.
{ cat "$repo/Release"; printf '\n'; } >"$scratch/expected"
verify "$scratch/trusted.gpg" "$fingerprint" "$repo/Release.gpg" "$repo/Release"
verify "$scratch/trusted.gpg" "$fingerprint" --output "$scratch/verified" "$repo/InRelease"
cmp "$scratch/expected" "$scratch/verified"
rm "$scratch/verified"
verify "$scratch/alternate.gpg" "$alternate_fingerprint" "$assets/alternate.gpg" "$repo/Release"
verify "$scratch/alternate.gpg" "$alternate_fingerprint" --output "$scratch/verified" \
    "$assets/alternate.inrelease"
cmp "$scratch/expected" "$scratch/verified"
rm "$scratch/verified"

# One actual signer message combines CRLF, dash escaping (including a line
# that resembles the armor delimiter), and trailing spaces/tabs.
verify "$scratch/trusted.gpg" "$fingerprint" --output "$scratch/verified" "$assets/canonical.asc"
grep -q '^- - an escaped line' "$assets/canonical.asc"
grep -q '^- -----BEGIN PGP SIGNATURE----- ' "$assets/canonical.asc"
{ sed 's/[[:space:]]*$//' "$assets/canonical.txt"; printf '\n'; } >"$scratch/expected"
sed 's/[[:space:]]*$//' "$scratch/verified" >"$scratch/actual"
cmp "$scratch/expected" "$scratch/actual"
sed 's/[[:space:]]*$//' "$assets/canonical.asc" >"$scratch/canonical-lf.asc"
verify "$scratch/trusted.gpg" "$fingerprint" "$scratch/canonical-lf.asc"

check_digest() {
    algorithm=$1 expected=$2 size=$3 path=$4
    test "$(wc -c <"$repo/$path")" -eq "$size" || fail "wrong size: $path"
    result=$("$algorithm" "$repo/$path")
    test "${result%% *}" = "$expected" || fail "wrong $algorithm: $path"
}

check_entries() {
    index=$1 field=$2 algorithm=$3 prefix=$4
    shift 4
    awk -v field="$field:" -v prefix="$prefix" '
        /^[^[:space:]]/ { active = ($0 == field); next }
        active && NF { if (NF != 3) exit 1; print $1, $2, prefix $3 }
    ' "$repo/$index" >"$scratch/entries"
    test "$(awk '{print $3}' "$scratch/entries" | sort)" = "$(printf '%s\n' "$@" | sort)" ||
        fail "$index $field lists the wrong files"
    while read -r hash bytes path; do
        check_digest "$algorithm" "$hash" "$bytes" "$path"
    done <"$scratch/entries"
}

echo "Verify the Release → indexes → binary and source links"
grep -Fx 'Architectures: amd64' "$repo/Release"
grep -Fx 'Archive: standard' "$repo/Release"
grep -Fx 'Codename: standard' "$repo/Release"
grep -Fx 'Label: Test:Signing' "$repo/Release"
grep -Eq '^Origin: obs://[^ ]+/Test:Signing/standard$' "$repo/Release"
grep -Eq '^Date: .+ \+0000$' "$repo/Release"
grep -Fx 'Package: hello' "$repo/Packages"
grep -Fx 'Package: hello' "$repo/Sources"
grep -Fx 'Directory: src' "$repo/Sources"
for index in Packages Sources; do
    gzip -dc "$repo/$index.gz" >"$scratch/expanded"
    cmp "$repo/$index" "$scratch/expanded"
done
check_entries Release MD5Sum md5sum '' Packages Packages.gz Sources Sources.gz
check_entries Release SHA1 sha1sum '' Packages Packages.gz Sources Sources.gz
check_entries Release SHA256 sha256sum '' Packages Packages.gz Sources Sources.gz

deb=hello_2.10-3_amd64.deb
binary=amd64/$deb
link=$(sed -n 's/^Filename: //p' "$repo/Packages")
link=${link#./}
test "$link" = "$binary" || fail "wrong Packages link: $link"
check_digest sha256sum "$(sed -n 's/^SHA256: //p' "$repo/Packages")" \
    "$(sed -n 's/^Size: //p' "$repo/Packages")" "$binary"
set -- hello_2.10-3.dsc hello_2.10-3.debian.tar.xz hello_2.10.orig.tar.gz hello_2.10.orig.tar.gz.asc
check_entries Sources Files md5sum src/ "src/$1" "src/$2" "src/$3" "src/$4"
check_entries Sources Checksums-Sha1 sha1sum src/ "src/$1" "src/$2" "src/$3" "src/$4"
check_entries Sources Checksums-Sha256 sha256sum src/ "src/$1" "src/$2" "src/$3" "src/$4"

begin_case() {
    echo "APT case: $1"
    case_dir=$scratch/$1
    install -d -m 0755 "$case_dir" "$case_dir/lists"
    install -d -o _apt -m 0755 "$case_dir/download"
    cat >"$case_dir/obsr.sources" <<EOF
Types: deb deb-src
URIs: copy:$repo
Suites: ./
Signed-By: $trusted $fingerprint!
EOF
    # copy: fetches and verifies the requested bytes rather than reusing the
    # local uncompressed sibling of a requested .gz, as file: may do.
    cat >"$case_dir/apt.conf" <<EOF
Dir::Etc::Parts "/dev/null";
Dir::Etc::Main "/dev/null";
Dir::Etc::SourceList "$case_dir/obsr.sources";
Dir::Etc::SourceParts "/dev/null";
Dir::State::Lists "$case_dir/lists";
Dir::Cache::PkgCache "";
Dir::Cache::SrcPkgCache "";
APT::Architecture "amd64";
APT::Architectures { "amd64"; };
APT::Update::Error-Mode "any";
Acquire::Languages "none";
Acquire::Retries "0";
Acquire::CompressionTypes::Order { "$2"; };
EOF
}

apt() (
    cd "$case_dir/download"
    APT_CONFIG=$case_dir/apt.conf apt-get "$@"
)

download() {
    apt download hello=2.10-3
    # Only acquire the source group; the Debian base image need not install dpkg-dev.
    apt source --download-only hello=2.10-3
    cmp "$repo/$binary" "$case_dir/download/$deb"
    for name do
        cmp "$repo/src/$name" "$case_dir/download/$name"
    done
}

begin_case inline gz
apt update
test -f "$case_dir/lists/"*_InRelease
download "$@"
mv "$repo/InRelease" "$scratch/InRelease"
begin_case detached uncompressed
apt update
test -f "$case_dir/lists/"*_Release.gpg
download "$@"
mv "$scratch/InRelease" "$repo/InRelease"

flip_byte() {
    fd_path=$1 offset=$2
    byte=$(dd if="$fd_path" bs=1 skip="$offset" count=1 status=none | od -An -tu1)
    test -n "$byte" || fail "no byte to corrupt in $fd_path"
    if [ "$((byte))" -eq 0 ]; then
        printf '\001'
    else
        printf '\000'
    fi | dd of="$fd_path" bs=1 seek="$offset" count=1 conv=notrunc status=none
}

corrupt_signature() {
    # Replace a base64 character inside the signature packet, not plaintext or
    # its armor header. The replacement always differs from the original.
    awk '
        /^-----BEGIN PGP SIGNATURE-----$/ { signature = 1 }
        signature && /^$/ { packet = 1; print; next }
        packet && /^[A-Za-z0-9+/]/ && ++rows == 3 {
            print substr($0, 1, 16) (substr($0, 17, 1) == "A" ? "B" : "A") substr($0, 18)
            packet = 0
            next
        }
        { print }
    ' "$1" >"$2"
}

for signature in InRelease Release.gpg; do
    if [ "$signature" = Release.gpg ]; then
        mv "$repo/InRelease" "$scratch/InRelease"
    fi
    mv "$repo/$signature" "$scratch/$signature.good"
    corrupt_signature "$scratch/$signature.good" "$repo/$signature"
    if [ "$signature" = InRelease ]; then
        reject 'BADARMOR|BADSIG|ERRSIG|NODATA|CRC error' \
            verify "$scratch/trusted.gpg" "$fingerprint" "$repo/$signature"
    else
        reject 'BADARMOR|BADSIG|ERRSIG|NODATA|CRC error' \
            verify "$scratch/trusted.gpg" "$fingerprint" "$repo/$signature" "$repo/Release"
    fi
    begin_case "bad-$signature" gz
    reject 'NODATA|BADSIG|ERRSIG|invalid signature|not signed' apt update
    mv "$scratch/$signature.good" "$repo/$signature"
    if [ "$signature" = Release.gpg ]; then
        mv "$scratch/InRelease" "$repo/InRelease"
    fi
done

for path in InRelease Release; do
    if [ "$path" = Release ]; then
        mv "$repo/InRelease" "$scratch/InRelease"
    fi
    cp "$repo/$path" "$scratch/plaintext.good"
    sed -i 's/^Archive: standard$/Archive: tampered/' "$repo/$path"
    begin_case "tampered-$path" gz
    reject 'BADSIG' apt update
    mv "$scratch/plaintext.good" "$repo/$path"
    if [ "$path" = Release ]; then
        mv "$scratch/InRelease" "$repo/InRelease"
    fi
done

for index in Packages Sources; do
    for compression in uncompressed gz; do
        path=$index
        if [ "$compression" = gz ]; then
            path=$index.gz
        fi
        cp "$repo/$path" "$scratch/index.good"
        if [ "$compression" = gz ]; then
            # Byte 4 in a gzip header is part of the mtime; the stream stays valid.
            flip_byte "$repo/$path" 4
        else
            # APT appends the uncompressed representation as its last
            # fallback even when it is listed first in CompressionTypes.
            mv "$repo/$index.gz" "$scratch/compressed"
            sed -i 's/^Package: hello$/Package: jello/' "$repo/$path"
        fi
        begin_case "bad-$path" "$compression"
        reject 'Hash Sum mismatch' apt update
        mv "$scratch/index.good" "$repo/$path"
        if [ "$compression" = uncompressed ]; then
            mv "$scratch/compressed" "$repo/$index.gz"
        fi
    done
done

for path in "$binary" "src/$1" "src/$2" "src/$3" "src/$4"; do
    begin_case "bad-${path##*/}" gz
    apt update
    cp "$repo/$path" "$scratch/package.good"
    flip_byte "$repo/$path" 0
    case "$path" in
        amd64/*) reject 'Hash Sum mismatch' apt download hello=2.10-3 ;;
        src/*) reject 'Hash Sum mismatch' apt source --download-only hello=2.10-3 ;;
    esac
    grep -F "${path##*/}" "$scratch/rejection"
    mv "$scratch/package.good" "$repo/$path"
done

# Serve the valid alternate signature pair together with its public key. An
# independent client still only accepts the originally configured fingerprint.
cp "$assets/alternate.asc" "$repo/Release.key"
cp "$assets/alternate.inrelease" "$repo/InRelease"
cp "$assets/alternate.gpg" "$repo/Release.gpg"
begin_case alternate-inline gz
reject 'NO_PUBKEY' apt update
rm "$repo/InRelease"
begin_case alternate-detached gz
reject 'NO_PUBKEY' apt update
