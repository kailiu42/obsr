#!/bin/sh
# Usage: sh regen-golden.sh /path/to/osc [SCENARIO ...]
# Or:    sh regen-golden.sh /path/to/osc --alternate /path/to/rust/osc
# Use a Python interpreter with the pinned checkout's regular osc dependencies.
set -eu
exec "${PYTHON:-python3}" "$(dirname "$0")/mock_server.py" "$@"
