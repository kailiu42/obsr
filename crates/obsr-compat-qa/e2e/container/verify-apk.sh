#!/bin/sh
set -eu
export LC_ALL=C

fail() {
    echo "APK client: $*" >&2
    exit 1
}

[ "$#" -eq 3 ] || fail 'usage: verify-apk.sh {v1|v2|withdrawn} HTTPS_URL KEY_FILENAME'
phase=$1
repo=${2%/}
key=$3
case "$phase" in v1|v2|withdrawn) ;; *) fail "unexpected phase: $phase" ;; esac
case "$repo" in https://?*) ;; *) fail 'expected an HTTPS repository URL' ;; esac
case "$key" in
    *[!A-Za-z0-9_.@+:-]*|.*) fail "unsafe key filename: $key" ;;
    ?*.rsa.pub) ;;
    *) fail "unexpected key filename: $key" ;;
esac

. /etc/os-release
arch=x86_64
case "$ID:$VERSION_ID:$(apk --print-arch):$(apk --version)" in
    alpine:3.22.*:x86_64:'apk-tools 2.14.'*) ;;
    *) fail 'expected the pinned Alpine 3.22 x86_64 client' ;;
esac

# apk-tools 2.x's HTTPS fetcher prefers its own CA file if present.
cp /work/ca.crt /etc/apk/ca.pem
export SSL_CERT_FILE=/work/ca.crt SSL_CERT_DIR=/work/no-other-ca
snapshot=/work/$phase
project_pem=/work/project-key.pem
upgrade=/work/upgrade-root
negative=/work/negative
disposable_key=obsr-e2e-disposable.rsa.pub

client() {
    root=$1
    shift
    apk --root "$root" --arch "$arch" --keys-dir etc/apk/keys \
        --repositories-file "$root/etc/apk/repositories" --no-progress --timeout 30 "$@"
}

init_root() {
    root=$1
    # A new root has no system keys, repositories, installed DB, or cache.
    mkdir "$root"
    mkdir -p "$root/etc/apk/keys"
    cp "$3" "$root/etc/apk/keys/$4"
    : > "$root/etc/apk/repositories"
    client "$root" add --initdb
    printf '%s\n' "$2" > "$root/etc/apk/repositories"
}

update_index() {
    (
        expected_count=$1
        shift
        output=$(client "$@" update 2>&1) || fail "could not authenticate index: $output"
        printf '%s\n' "$output"
        if printf '%s\n' "$output" | grep -Eq '^(WARNING|ERROR):'; then
            fail "index was not accepted: $output"
        fi
        printf '%s\n' "$output" | grep -Fxq "OK: $expected_count distinct packages available" ||
            fail "did not load the expected index: $output"
    )
}

reject() {
    (
        label=$1
        diagnostic=$2
        shift 2
        result=0
        output=$("$@" 2>&1) || result=$?
        if [ "$result" -eq 0 ] || [ "$result" -ge 128 ] ||
            ! printf '%s\n' "$output" | grep -Eq "$diagnostic"; then
            fail "$label: expected refusal matching $diagnostic, got status $result: $output"
        fi
        printf 'Rejected %s (status %s):\n%s\n' "$label" "$result" "$output"
    )
}

reject_index() {
    (
        label=$1
        diagnostic=$2
        install_root=$3
        status=0
        output=$(client "$install_root" --no-network update 2>&1) || status=$?
        # 2.14 can log a local index's signature error but return success
        # and count parsed entries. Prove the solver cannot install from it.
        if [ "$status" -ge 128 ] || ! printf '%s\n' "$output" | grep -Eq "$diagnostic"; then
            fail "$label: expected signature error matching $diagnostic, got status $status: $output"
        fi
        printf 'Rejected %s (index diagnostics, status %s):\n%s\n' "$label" "$status" "$output"
        reject "$label installation" "$diagnostic" client "$install_root" --no-network add obsr-app
        [ -z "$(installed "$install_root")" ] && [ ! -e "$install_root/usr/bin/obsr-app" ] ||
            fail "$label changed the empty installation"
    )
}

authenticate_snapshot() {
    mirror=/work/$phase-snapshot-repo
    verifier=/work/$phase-snapshot-root
    mkdir -p "$mirror/$arch"
    ln -s "$snapshot/APKINDEX.tar.gz" "$mirror/$arch/APKINDEX.tar.gz"
    init_root "$verifier" "$mirror" "$project_pem" "$key"
    case "$phase" in withdrawn) count=2 ;; *) count=3 ;; esac
    update_index "$count" "$verifier" --no-network
    for file in "$snapshot"/*.apk; do
        client "$verifier" --no-network --repositories-file /dev/null verify "$file"
    done
}

fetch_snapshot() {
    (
        install_root=$1
        shift
        downloads=/work/$phase-native-fetch
        mkdir "$downloads"
        client "$install_root" fetch --recursive --output "$downloads" "$@"
        cd "$downloads"
        awk '{ print $1 "  " $2 }' "$snapshot/expected.tsv" | sha256sum -c -
    )
}

installed() {
    (
        contents=$(client "$1" --repositories-file /dev/null list --installed)
        printf '%s\n' "$contents" | awk 'NF { print $1 }' | sort
    )
}

check_install() {
    (
        install_root=$1
        version=$2
        with_app=$3
        expected=$(printf 'obsr-data-%s-r1\nobsr-lib-%s-r1' "$version" "$version")
        if [ "$with_app" = yes ]; then
            expected=$(printf 'obsr-app-%s-r1\n%s' "$version" "$expected")
        fi
        actual=$(installed "$install_root")
        [ "$actual" = "$expected" ] || fail "installed in $install_root: expected [$expected], got [$actual]"
        test -s "$install_root/usr/lib/libobsr.so.1" || fail 'missing shared library'
        printf '%s\n' "$version" | cmp -s - "$install_root/usr/share/obsr/data" ||
            fail "incorrect split package data; expected $version"
        app="$install_root/usr/bin/obsr-app"
        if [ "$with_app" = yes ]; then
            test -x "$app" || fail 'missing executable'
            output=$(/lib/ld-musl-x86_64.so.1 --library-path "$install_root/usr/lib" "$app")
            [ "$output" = "built=$version runtime=$version" ] || fail "incorrect app output: $output"
            printf 'Installed %s: %s\n' "$install_root" "$output"
        else
            test ! -e "$app" || fail 'withdrawn app is present'
            printf 'Installed %s: library and split data %s, no app\n' "$install_root" "$version"
        fi
    )
}

installed_state() {
    installed "$1"
    sha256sum "$1/usr/bin/obsr-app" "$1/usr/lib/libobsr.so.1" "$1/usr/share/obsr/data"
}

stale_repositories() {
    # Check the existing client's fetch failure without asking it to reinstall.
    # A separate fresh root must also refuse to install the advertised app.
    local_repos=/work/stale-repositories
    fetched=/work/stale-fetch
    mkdir "$fetched"
    before=$(installed_state "$upgrade")
    for kind in mismatched missing; do
        printf '%s\n' "$negative/stale-$kind" > "$local_repos"
        update_index 3 "$upgrade" --no-network --repositories-file "$local_repos"
        case "$kind" in
            mismatched) diagnostic='obsr-app-1\.0-r1: BAD signature' ;;
            missing) diagnostic='obsr-app-1\.0-r1: (No such file or directory|package mentioned in index not found)' ;;
        esac
        reject "old index with $kind package" "$diagnostic" client "$upgrade" \
            --repositories-file "$local_repos" --no-network fetch --output "$fetched" obsr-app
        [ -z "$(ls -A "$fetched")" ] || fail "apk saved a package from the $kind repository"
        stale=/work/stale-$kind-root
        init_root "$stale" "$negative/stale-$kind" "$project_pem" "$key"
        update_index 3 "$stale" --no-network
        reject "install with old index and $kind package" "$diagnostic" client "$stale" \
            --no-network add obsr-app
        stale_installed=$(installed "$stale")
        if [ -e "$stale/usr/bin/obsr-app" ] || [ -L "$stale/usr/bin/obsr-app" ] ||
            printf '%s\n' "$stale_installed" | grep -q '^obsr-app-'; then
            fail "apk installed the app from the $kind repository"
        fi
        [ "$before" = "$(installed_state "$upgrade")" ] || fail "installed state changed after $kind package"
    done
    check_install "$upgrade" 1.0 yes
}

negative_trust() {
    pinned=/work/v2-snapshot-root
    wrong=/work/wrong-key-root
    alternative=/work/disposable-signer-root
    init_root "$wrong" /work/v2-snapshot-repo "$negative/$disposable_key" "$key"
    reject_index 'same filename with wrong RSA key (index)' 'BAD signature' "$wrong"
    reject 'same filename with wrong RSA key (package)' 'BAD signature' client "$wrong" \
        --repositories-file /dev/null --no-network verify "$snapshot/obsr-data-2.0-r1.apk"

    # First show the disposable signer and its artifacts work in an independent
    # trust root; neither that key nor its repository is in the project root.
    init_root "$alternative" "$negative/disposable-index" "$negative/$disposable_key" "$disposable_key"
    update_index 3 "$alternative" --no-network
    client "$alternative" --repositories-file /dev/null --no-network verify "$negative/disposable.apk"
    reject 'disposable-signed APK' 'UNTRUSTED' client "$pinned" \
        --repositories-file /dev/null --no-network verify "$negative/disposable.apk"

    for kind in control data signature unsigned non-v2; do
        case "$kind" in
            unsigned) diagnostic='UNTRUSTED|BAD signature' ;;
            non-v2) diagnostic='BAD archive|format error|IO ERROR' ;;
            *) diagnostic='BAD signature' ;;
        esac
        reject "$kind APK" "$diagnostic" client "$pinned" --repositories-file /dev/null \
            --no-network verify "$negative/$kind.apk"
    done
    for kind in damaged unsigned disposable; do
        untrusted="/work/$kind-index-root"
        init_root "$untrusted" "$negative/$kind-index" "$project_pem" "$key"
        case "$kind" in
            damaged) diagnostic='BAD signature' ;;
            *) diagnostic='UNTRUSTED signature|Refusing to use untrusted repository indexes' ;;
        esac
        reject_index "$kind APKINDEX" "$diagnostic" "$untrusted"
    done
}

authenticate_snapshot
case "$phase" in
    v1)
        init_root "$upgrade" "$repo" "$project_pem" "$key"
        update_index 3 "$upgrade"
        fetch_snapshot "$upgrade" obsr-app
        client "$upgrade" add obsr-app
        check_install "$upgrade" 1.0 yes
        ;;
    v2)
        check_install "$upgrade" 1.0 yes
        negative_trust
        stale_repositories
        # The original v1 database and world are reused; update and upgrade
        # must replace the packages rather than creating a new installation.
        test "$(cat "$upgrade/etc/apk/repositories")" = "$repo" || fail 'repository URL changed before upgrade'
        # Refresh within apk's cache freshness interval. Its count includes
        # three installed v1 packages as well as the three available v2 packages.
        update_index 6 "$upgrade" --force-refresh
        fetch_snapshot "$upgrade" obsr-app
        client "$upgrade" upgrade
        check_install "$upgrade" 2.0 yes

        clean=/work/v2-clean-root
        init_root "$clean" "$repo" "$project_pem" "$key"
        update_index 3 "$clean"
        client "$clean" add obsr-app
        check_install "$clean" 2.0 yes
        ;;
    withdrawn)
        clean=/work/withdrawn-root
        init_root "$clean" "$repo" "$project_pem" "$key"
        update_index 2 "$clean"
        fetch_snapshot "$clean" obsr-lib obsr-data
        client "$clean" add obsr-lib obsr-data
        check_install "$clean" 2.0 no
        reject 'withdrawn app' 'obsr-app \(no such package\)' client "$clean" add obsr-app
        check_install "$clean" 2.0 no
        ;;
esac
