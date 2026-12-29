#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ne 2 ]; then
    echo "usage: sh $0 rpm|arch|alpine|debian|yocto NEW_DEST" >&2
    exit 2
fi
case "$1" in
    rpm|arch|alpine|debian)
        # Insert the probe before building .dsc/.tar or source digests.
        scratch=$(mktemp -d)
        trap 'rm -rf -- "$scratch"' 0
        cp -R "$here/../recipes" "$scratch/recipes"
        printf "\nprintf '%%s\\\\n' OBSR_QA_CHECK_LEGACY_EXECUTED\n" >>"$scratch/recipes/run-check"
        sh "$scratch/recipes/materialize.sh" "$1" pass "$2"
        ;;
    yocto)
        # The lab installs this layer with its real resolved dependency layer.
        mkdir "$2"
        cp -R "$here/../recipes/yocto/." "$2/"
        cp "$here/legacy-check.inc" "$2/recipes-qa/probes/"
        printf '\nrequire legacy-check.inc\n' >>"$2/recipes-qa/probes/obsr-check-a.bb"
        ;;
    *) echo "unsupported format: $1" >&2; exit 2 ;;
esac
