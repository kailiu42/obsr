#!/usr/bin/env bash

# Source from the host harness. PRIVATE is a disposable host-only directory;
# the only files copied into EVIDENCE are the public key and certificate.
generate_project_key() (
    umask 077
    local private evidence state source
    local revision=89781af86fa8090380991ed9610ae44145c23af8
    local user=obsr-pesign-qa@example.invalid
    mkdir -p -- "$1" "$2" || return
    private=$(cd -- "$1" && pwd -P) || return
    evidence=$(cd -- "$2" && pwd -P) || return
    if [[ $private == *[[:space:]]* ]]; then
        printf 'obs-sign requires a private path without whitespace: %s\n' "$private" >&2
        return 1
    fi

    state=$private/signer
    source=$state/obs-sign
    mkdir -- "$state" &&
        mkdir -- "$source" "$state/gnupg" "$state/phrases" "$state/tmp" || return
    git -C "$source" init --quiet &&
        git -C "$source" fetch --quiet --depth=1 https://github.com/openSUSE/obs-sign.git "$revision" &&
        git -C "$source" checkout --quiet --detach "$revision" || return
    if [[ $(git -C "$source" rev-parse HEAD) != "$revision" ]]; then
        printf 'obs-sign checkout does not match pinned revision %s\n' "$revision" >&2
        return 1
    fi
    make --no-print-directory --silent -C "$source" sign || return

    printf 'user: %s\nserver: 127.0.0.1\nphrases: %s/phrases\ntmpdir: %s/tmp\n' \
        "$user" "$state" "$state" > "$state/sign.conf" &&
        : > "$state/phrases/$user" || return

    with_signer "$private" _pesign_generate_public_material "$user" "$state" || return
    install -m 0644 -- "$state/project.asc" "$state/_projectcert.crt" "$evidence"
)

_pesign_generate_public_material() {
    local user=$1 state=$2
    # -C requires a primary RSA key with an expiration and an email UID.
    gpg --quiet --batch --pinentry-mode loopback --passphrase '' \
        --quick-generate-key "OBSR pesign QA <$user>" rsa2048 sign 7d &&
        gpg --batch --armor --export "$user" > "$state/project.asc" &&
        pesign_obs_sign -h sha256 -C "$state/project.asc" > "$state/_projectcert.crt" &&
        openssl verify -check_ss_sig \
            -CAfile "$state/_projectcert.crt" "$state/_projectcert.crt" > /dev/null
}

pesign_obs_sign_version() {
    local revision
    revision=$(git -C "$1/signer/obs-sign" rev-parse HEAD) || return
    printf 'obs-sign %s\n' "$revision"
}

# Invoke a host command or Bash function in an isolated signing environment.
with_signer() (
    local _pesign_signer_state
    _pesign_signer_state=$(cd -- "$1/signer" && pwd -P) || return
    shift
    export GNUPGHOME=$_pesign_signer_state/gnupg SIGN_CONF=$_pesign_signer_state/sign.conf
    unset SIGN_GCRYPT SIGN_USE_AGENT SIGN_MODULEPATH
    trap 'gpgconf --kill gpg-agent' EXIT
    "$@"
)

# Upstream's pipe transport launches real signd for each request, without
# listening on a port or using a system sign.conf or system GPG keyring.
pesign_obs_sign() {
    local source=${_pesign_signer_state:?use pesign_obs_sign inside with_signer}/obs-sign
    "$source/sign" --test-sign "$source/signd" "$@"
}

sign_project_rpm() {
    local private=$1
    shift
    with_signer "$private" _pesign_sign_rpms "$@"
}

_pesign_sign_rpms() {
    # obs-sign leaves already signed RPMs untouched unless stripped first.
    pesign_obs_sign -r --delsign -- "$@" &&
        pesign_obs_sign -h sha256 -r -- "$@"
}
