#!/usr/bin/env bash
set -euo pipefail
oracle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
read -r tag commit < "$oracle/OBS_BUILD_REF"
case ${1:-} in
    ''|buildconfig|prjconf|macros|expand|spec|recipe|version|rich) ;;
    *) echo "Usage: $0 [KIND]" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { echo "Usage: $0 [KIND]" >&2; exit 2; }
if [[ ${1:-} != buildconfig && -z ${ORACLE_IMAGE:-} ]]; then
    ORACLE_IMAGE=$("$oracle/run.sh" --build)
    export ORACLE_IMAGE
fi
for case_dir in "$oracle"/../tests/golden/*/*/; do
    kind=$(basename -- "$(dirname -- "${case_dir%/}")")
    [[ $# == 0 || $kind == "$1" ]] || continue
    output=$(mktemp)
    trap 'rm -f -- "$output"' EXIT
    if [[ $kind == buildconfig ]]; then
        perl "$oracle/concatconfigs.pl" "$case_dir" > "$output"
        expected=expected.conf
    else
        "$oracle/run.sh" "$kind" "$case_dir" |
            python3 -c '
import json, sys
result = json.load(sys.stdin)
print("{")
print(f"  \"obs_build\": {json.dumps(sys.argv[1])},")
print(f"  \"commit\": {json.dumps(sys.argv[2])},")
print("  \"result\": {")
print(",\n".join(f"    {json.dumps(arch)}: {json.dumps(value, separators=(chr(44), chr(58)), sort_keys=True)}" for arch, value in sorted(result.items())))
print("  }\n}")
' "$tag" "$commit" > "$output"
        expected=expected.json
    fi
    chmod 0644 "$output"
    mv -- "$output" "$case_dir/$expected"
done
