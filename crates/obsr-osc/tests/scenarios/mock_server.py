#!/usr/bin/env python3
"""Replay the osc goldens over loopback; only regeneration uses Python osc."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
from shlex import quote
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import parse_qsl, urlsplit
from xml.etree import ElementTree


SCENARIOS = Path(__file__).resolve().parent
UPSTREAM = "5471c710af05139f9e39b2fad3b43e425629e69f"
BASE_OSCRC = """\
[general]
apiurl=@API@
check_for_request_on_action=0
status_mtime_heuristic=0
http_retries=1
{general}
[@API@]
{host}
"""
ALTERNATE = [
    ("01-checkout", True),
    ("05-add", False),
    ("06-rm", False),
    ("07-status-project", True),
    ("08-commit", False),
    ("09-update", True),
]


def target_key(target):
    url = urlsplit(target)
    return url.path, sorted(parse_qsl(url.query, keep_blank_values=True), key=lambda item: item[0])


def payload(data, key):
    if key + "_file" in data:
        return (SCENARIOS / data[key + "_file"]).read_bytes()
    return data.get(key, "").encode()


@contextmanager
def replay(requests, python):
    script = []
    for step in requests:
        request = step["request"] if python else step.get("rust_request", step["request"])
        if request is not None:
            response = step.get("response", {}) if python else step.get("rust_response", step.get("response", {}))
            script.append((request, response))
    position = 0
    errors = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self):
            nonlocal position
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            actual = (self.command, target_key(self.path), body)
            while position < len(script):
                request, response = script[position]
                expected = (request.get("method", "GET"), target_key(request["target"]), payload(request, "body"))
                if expected[:2] == actual[:2] and (
                    body == expected[2] or request.get("xml_body") and xml_equal(body, expected[2])
                ):
                    position += 1
                    contents = payload(response, "body")
                    self.send_response(response.get("status", 200))
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(contents)))
                    self.end_headers()
                    self.wfile.write(contents)
                    return
                if not request.get("optional", False):
                    break
                position += 1
            errors.append(f"request {position + 1}: got {actual!r}; expected {script[position:position + 1]!r}")
            self.send_error(418, "unexpected scenario request")

        do_GET = do_POST = do_PUT = do_DELETE = respond

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        api = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield api, errors
        finally:
            server.shutdown()
            thread.join()
        errors.extend(f"missing request: {step}" for step, _ in script[position:] if not step.get("optional", False))


def normalize(data, api, root):
    return data.replace(api.encode(), b"@API@").replace(os.fsencode(root), b"@ROOT@")


def copy_before(scenario_path, spec, work):
    for name in spec.get("before_from", []):
        shutil.copytree(SCENARIOS / name / "after", work, dirs_exist_ok=True)
    before = scenario_path / "before"
    if before.exists():
        shutil.copytree(before, work, dirs_exist_ok=True)


def apply_file_changes(spec, work):
    for relative, contents in spec.get("files", {}).items():
        destination = work / relative
        if contents is None:
            destination.unlink()
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(contents.encode())


def run(scenario_path, spec, argv, python, root, reuse_work=False):
    work = root / "work"
    work.mkdir(exist_ok=True)
    if not reuse_work:
        copy_before(scenario_path, spec, work)
    apply_file_changes(spec, work)
    cwd = work / spec.get("cwd", ".")
    with replay(spec.get("requests", []), python) as (api, errors):
        if spec.get("git"):
            subprocess.run(
                ["git", "init", "--quiet", "--initial-branch=main", str(cwd)],
                env={"HOME": str(root), "PATH": os.environ["PATH"]}, check=True, capture_output=True,
            )
            metadata = cwd / ".git/obs/main/meta.json"
            metadata.parent.mkdir(parents=True)
            metadata.write_text(json.dumps({**spec["git"], "apiurl": api}))
        for apiurl in work.rglob(".osc/_apiurl"):
            apiurl.write_bytes(apiurl.read_bytes().replace(b"@API@", api.encode()))
        config = root / "oscrc"
        host = "allow_http=1\n" + ("user=alice\npass=golden-placeholder\n" if python else "oidc_token_store=file\n")
        config.write_text(BASE_OSCRC.format(general=spec.get("oscrc", ""), host=host).replace("@API@", api))
        config.chmod(0o600)
        env = {
            "HOME": str(root),
            "PATH": os.environ["PATH"],
            "LANG": "C.UTF-8",
            "TZ": "UTC",
            "PYTHONPATH": os.environ.get("PYTHONPATH", ""),
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "OSC_CONFIG": str(config),
            "XDG_CACHE_HOME": str(root / "cache"),
            "XDG_STATE_HOME": str(root / "state"),
        }
        if spec.get("editor"):
            env["VISUAL"] = f"/bin/sh {quote(str(SCENARIOS / 'editor.sh'))} {quote(spec['editor'])}"
        if not python:
            env.update(spec.get("rust_env", {}))
        output = subprocess.run(
            [*argv, *(arg.replace("@API@", api) for arg in spec["argv"])],
            cwd=cwd, env=env, input=spec.get("stdin", "").encode(), capture_output=True, timeout=15,
        )
    out = normalize(output.stdout, api, root)
    err = normalize(output.stderr, api, root)
    if errors or b"Traceback (most recent call last)" in err or output.returncode < 0:
        raise RuntimeError(f"{scenario_path.name}: {errors}\nstdout: {out!r}\nstderr: {err!r}")
    for apiurl in work.rglob(".osc/_apiurl"):
        apiurl.write_bytes(normalize(apiurl.read_bytes(), api, root))
    return work, out, err, f"{output.returncode}\n".encode()


def save(scenario_path, work, *output):
    for name, data in zip(("stdout", "stderr", "exit_code"), output, strict=True):
        (scenario_path / name).write_bytes(data)
    after = scenario_path / "after"
    if after.exists():
        shutil.rmtree(after)
    if any(path.name != ".git" for path in work.iterdir()):
        shutil.copytree(work, after, ignore=shutil.ignore_patterns(".git"))


def xml_equal(left, right):
    try:
        return ElementTree.canonicalize(left, strip_text=True) == ElementTree.canonicalize(right, strip_text=True)
    except ElementTree.ParseError:
        return False


def snapshot(root):
    return {
        path.relative_to(root): (path.read_bytes() if path.is_file() else None)
        for path in root.rglob("*")
        if ".git" not in path.relative_to(root).parts
        and (path.is_file() or path.name in ("_in_update", "_in_commit"))
    }


def check_alternating_step(path, spec, python, work, stdout, stderr, exit_code):
    actual = (stdout, stderr, exit_code)
    expected = [(path / name).read_bytes() for name in ("stdout", "stderr", "exit_code")]
    if not python:
        for line in spec.get("python_progress", []):
            expected[1] = expected[1].replace(f"{line}\n".encode(), b"", 1)
        for index, key in enumerate(("rust_stdout", "rust_stderr", "rust_exit_code")):
            if key in spec:
                expected[index] = (f"{spec[key]}\n" if index == 2 else spec[key]).encode()
    if tuple(expected) != actual:
        raise RuntimeError(f"{path.name}: stdout/stderr/exit mismatch\nexpected {expected!r}\nactual   {actual!r}")
    want, got = snapshot(path / "after"), snapshot(work)
    if want.keys() != got.keys():
        raise RuntimeError(f"{path.name}: snapshot paths differ: {want.keys() ^ got.keys()}")
    for file, contents in want.items():
        if contents != got[file] and not (
            file.parent.name == ".osc" and file.name in ("_files", "_packages") and xml_equal(contents, got[file])
        ):
            raise RuntimeError(f"{path.name}: snapshot differs for {file}")


def checked_oracle(checkout):
    head = subprocess.check_output(["git", "-C", checkout, "rev-parse", "HEAD"], text=True).strip()
    if head != UPSTREAM or subprocess.check_output(["git", "-C", checkout, "status", "--porcelain", "--untracked-files=no"]):
        raise SystemExit(f"expected a clean upstream osc checkout at {UPSTREAM}, got {head}")
    return [sys.executable, "-c", "import sys; sys.argv[0]='osc'; import osc.babysitter; osc.babysitter.main()"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("osc_checkout", type=Path)
    parser.add_argument("scenarios", nargs="*")
    parser.add_argument("--alternate", type=Path, metavar="RUST_OSC", help="use both clients on one working copy")
    args = parser.parse_args()
    checkout = args.osc_checkout.resolve()
    os.environ["PYTHONPATH"] = os.pathsep.join(filter(None, [str(checkout), os.environ.get("PYTHONPATH")]))
    oracle = checked_oracle(checkout)
    if args.alternate is not None:
        if args.scenarios:
            parser.error("--alternate takes the fixed six-step chain, not scenario arguments")
        rust = [str(args.alternate.resolve(strict=True))]
        with TemporaryDirectory() as tmp:
            for name, python in ALTERNATE:
                path = SCENARIOS / name
                spec = json.loads((path / "scenario.json").read_text())
                actual = run(path, spec, oracle if python else rust, python, Path(tmp), reuse_work=True)
                check_alternating_step(path, spec, python, *actual)
                print(f"{name}: {'Python' if python else 'Rust'}")
        return
    names = args.scenarios or sorted(path.parent.name for path in SCENARIOS.glob("*/scenario.json"))
    for name in names:
        path = SCENARIOS / name
        spec = json.loads((path / "scenario.json").read_text())
        with TemporaryDirectory() as tmp:
            save(path, *run(path, spec, oracle, True, Path(tmp)))
    print(f"Recorded {len(names)} scenarios with Python osc {UPSTREAM[:8]}")


if __name__ == "__main__":
    main()
