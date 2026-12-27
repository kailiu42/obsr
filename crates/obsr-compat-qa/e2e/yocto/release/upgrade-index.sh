#!/bin/sh
# SPDX-License-Identifier: MIT
# Loaded into the POSIX guest shell before it checks the native feed cache.
verified_index_sha256() {
    sum=$(sha256sum <"$1") || return
    digest=${sum%% *}
    test "$digest" = "$2" || return
    printf '%s\n' "$digest"
}
