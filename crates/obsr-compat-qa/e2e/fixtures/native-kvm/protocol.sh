#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077

die() { printf '%s\n' "$*" >&2; exit 1; }

[[ $# == 1 && -n $1 ]] || die 'Usage: bash protocol.sh REPORT_DIR'
[[ $(uname -s) == Linux ]] || die 'ProjectBoot protocol replay requires Linux.'
command -v cargo >/dev/null || die 'Install the Rust toolchain pinned by rust-toolchain.toml.'

if [[ ! -v OBSR_TEST_DATABASE_URL && ! -v OBSR_TEST_REDIS_URL ]]; then
    docker info >/dev/null 2>&1 ||
        die 'Enable Docker, or export both OBSR_TEST_DATABASE_URL and OBSR_TEST_REDIS_URL for disposable services.'
    services='Docker: PostgreSQL 17 and Valkey 8.1 testcontainers'
else
    [[ -n ${OBSR_TEST_DATABASE_URL:-} && -n ${OBSR_TEST_REDIS_URL:-} ]] ||
        die 'External mode requires both nonempty OBSR_TEST_DATABASE_URL (disposable PostgreSQL, CREATEDB role) and OBSR_TEST_REDIS_URL (disposable Redis/Valkey).'
    services='External: disposable PostgreSQL (isolated databases) and Redis/Valkey (isolated key namespaces)'
fi

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
mkdir -p -- "$1"
root=$(cd -- "$1" && pwd)
report=$(mktemp -d -- "$root/protocol.XXXXXXXX")
results=$report/results.txt
printf '%s\n' 'RFC-0008/0009 ProjectBoot protocol replay (not authorized KVM pool evidence)' \
    "Services: $services" \
    'SQLx: offline compilation; dispatcher integration tests connect to real test services' >"$results"
printf 'Protocol report: %s\n' "$results"

cd -- "$here/../../../../.."
export SQLX_OFFLINE=true LC_ALL=C

run() {
    local expected=$1
    local -a status
    shift
    {
        printf '\nCommand: cargo test --locked --color never'
        printf ' %q' "$@"
        printf '\n'
    } >>"$results"

    # Connection failures can include credentials. Persist only fixed status
    # lines, never diagnostics. Cargo success alone also allows zero matches.
    if cargo test --locked --color never "$@" 2>&1 |
        awk -v expected="$expected" '
            /^test result: ok\. [0-9]+ passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;/ {
                summaries++
                passed = $4
            }
            END { exit !(summaries == 1 && passed == expected) }
        '; then
        printf 'PASS: %s tests passed\n' "$expected" >>"$results"
    else
        status=("${PIPESTATUS[@]}")
        printf 'FAIL: cargo exit %s; expected %s passing tests (raw output not retained)\n' \
            "${status[0]}" "$expected" >>"$results"
        die 'ProjectBoot protocol replay failed; see the recorded command and status.'
    fi
}

# Revision 3 wire compatibility and the signed, lease-scoped grant.
run 1 -p obsr-proto --test codec -- --exact \
    project_boot_failures_preserve_revision_two_commit_wire_compatibility
run 1 -p obsr-proto --lib -- --exact \
    capability::tests::project_boot_grant_is_signed_and_does_not_expand_storage_scope

# Welcome negotiation, in-place capability rotation, and fenced commit replay.
run 3 -p obsr-worker --lib -- --exact \
    session::tests::native_welcome_refuses_project_first_downgrades_but_accepts_pinned \
    session::tests::w2_stale_renewal_cannot_resume_but_same_generation_can_rotate_live_capability \
    upload::tests::project_boot_failure_replays_on_the_current_lease_without_downgrading

# Real PostgreSQL for both binaries; project_boot also uses real Redis/Valkey.
run 1 -p obsr-dispatcher --features testing --test session_protocol -- --exact \
    project_boot_capability_follows_the_negotiation_of_each_lease
run 7 -p obsr-dispatcher --features testing --test project_boot

printf '\nPASS: ProjectBoot protocol replay\n' >>"$results"
printf '%s\n' 'ProjectBoot protocol replay passed.'
