#!/bin/sh
set -eu
case "$1" in
    meta) printf '%s\n' '<project name="P"><title>Edited</title><description /></project>' > "$2" ;;
    commit)
        temp="$2.editor"
        {
            printf '%s\n' 'Record editor changes'
            sed -n '/^--This line, and those below, will be ignored--$/,$p' "$2"
        } > "$temp"
        cat "$temp" > "$2"
        rm "$temp"
        ;;
    *) exit 2 ;;
esac
