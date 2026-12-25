#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""JSON entry point, shared by OCI and KVM executors."""

import argparse
import importlib
import json
import os
import sys

from session import Session, TOOL


MAX_REQUEST = 8 * 1024 * 1024
MODES = {"resolve": ("sources", "resolve"), "fetch": ("sources", "fetch"),
         "plan": ("plan", "run"), "build": ("build", "run")}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError(f"invalid JSON value: {value}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=MODES)
    args = cli.parse_args()
    # Native tools and BitBake server processes must never write into the
    # report stream, even if they write directly to stdout's file descriptor.
    with os.fdopen(os.dup(sys.stdout.fileno()), "w", encoding="utf-8") as report:
        sys.stdout.flush()
        os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
        try:
            payload = sys.stdin.buffer.read(MAX_REQUEST + 1)
            if len(payload) > MAX_REQUEST:
                raise ValueError("request exceeds 8 MiB")
            request = json.loads(payload, object_pairs_hook=unique_object,
                                 parse_constant=invalid_constant)
            release = (TOOL / "release").read_text(encoding="ascii").strip()
            with Session(release, args.mode, request).activate() as session:
                module, function = MODES[args.mode]
                result = getattr(importlib.import_module(module), function)(session)
            json.dump(result, report, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
            report.write("\n")
        except (ValueError, OSError, RuntimeError) as error:
            print(f"yocto-runner: {error}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
