#!/usr/bin/env python3
"""Compare the pinned osc CLI's local mode selection with the recorded samples."""

import argparse
import difflib
import json
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import unquote
from xml.etree import ElementTree


OSC_COMMIT = "5471c710af05139f9e39b2fad3b43e425629e69f"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "p2-source"
MATRIX = (
    ("run",),
    ("precommit",),
    ("localrun",),
    ("manualrun",),
    ("disabledrun",),
    ("runall",),
    ("run", "mode-buildtime"),
)
PROJECT = "home:alice:q0-cli-modes"
PACKAGE = "matrix"
PROBE = """#!/bin/sh
set -eu
test "$#" -eq 2 && test "$1" = '--outdir' || exit 1
name=${0##*/}
printf '%s\\n' "$name" > "$2/$name.txt"
"""


@contextmanager
def empty_project_services():
    class Api(BaseHTTPRequestHandler):
        def do_POST(self):
            if unquote(self.path) != f"/source/{PROJECT}/{PACKAGE}?cmd=getprojectservices":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.end_headers()
            self.wfile.write(b"<services/>")

        def log_message(self, *_args):
            pass

    with HTTPServer(("127.0.0.1", 0), Api) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def sample(checkout, scratch, apiurl):
    home = scratch / "home"
    home.mkdir()
    config = home / ".oscrc"
    config.write_text(
        f"[general]\napiurl = {apiurl}\n\n[{apiurl}]\nallow_http = 1\nuser = alice\npass = fixture\n",
        encoding="utf-8",
    )
    services = scratch / "services"
    services.mkdir()
    definition = FIXTURES / "modes-osc.xml"
    for entry in ElementTree.parse(definition).getroot():
        probe = services / entry.attrib["name"]
        probe.write_text(PROBE, encoding="utf-8")
        probe.chmod(0o755)

    env = {
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": str(checkout),
        "TERM": "dumb",
        "VC_MAILADDR": "alice@example.invalid",
        "VC_REALNAME": "Alice",
    }
    sandbox = [
        "bwrap", "--die-with-parent", "--ro-bind", "/", "/",
        "--overlay-src", "/usr/lib", "--tmp-overlay", "/usr/lib",
        "--bind", str(scratch), str(scratch),
        "--ro-bind", str(services), "/usr/lib/obs/service",
        "--",
    ]
    cli = [sys.executable, str(checkout / "osc-wrapper.py"), "--config", str(config)]
    version = subprocess.run(
        [*cli, "version"], cwd=scratch, env=env,
        text=True, stdout=subprocess.PIPE, timeout=8, check=True,
    ).stdout.strip()
    results = []
    for index, command in enumerate(MATRIX):
        working_copy = scratch / f"case-{index}"
        working_copy.mkdir()
        subprocess.run(
            [
                sys.executable, "-c",
                "import sys; from osc.obs_scm import Package; Package.init_package(*sys.argv[1:])",
                apiurl, PROJECT, PACKAGE, ".",
            ],
            cwd=working_copy, env=env, timeout=8, check=True,
        )
        shutil.copyfile(definition, working_copy / "_service")
        result = subprocess.run(
            [*sandbox, *cli, "service", *command], cwd=working_copy, env=env,
            text=True, capture_output=True, timeout=8, check=False,
        )
        results.append({
            "args": ["service", *command],
            "exit": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "outputs": {
                output.name: output.read_text(encoding="utf-8")
                for output in sorted(working_copy.glob("*.txt"))
            },
        })
    return {"osc_commit": OSC_COMMIT, "osc_version": version, "samples": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="unmodified checkout of the pinned osc source")
    parser.add_argument("--emit", action="store_true", help="print current observations as JSON")
    args = parser.parse_args()
    checkout = args.checkout.resolve()
    head = subprocess.check_output(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True,
    ).strip()
    if head != OSC_COMMIT:
        parser.error(f"osc checkout must be at {OSC_COMMIT}; got {head}")
    subprocess.run(["git", "-C", str(checkout), "diff", "--quiet", "HEAD", "--"], check=True)
    with tempfile.TemporaryDirectory(prefix="obsr-osc-modes-") as temp, empty_project_services() as apiurl:
        observed = json.dumps(sample(checkout, Path(temp), apiurl), indent=2) + "\n"
    if args.emit:
        sys.stdout.write(observed)
        return 0
    expected = (FIXTURES / "modes-osc.json").read_text(encoding="utf-8")
    if expected == observed:
        print(f"{len(MATRIX)} osc mode samples match")
        return 0
    sys.stderr.writelines(difflib.unified_diff(
        expected.splitlines(keepends=True), observed.splitlines(keepends=True),
        fromfile="modes-osc.json", tofile="observed",
    ))
    return 1


if __name__ == "__main__":
    sys.exit(main())
