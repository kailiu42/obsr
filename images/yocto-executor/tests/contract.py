# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real pinned BitBake in an isolated OCI executor."""

import hashlib
from functools import partial
from graphlib import TopologicalSorter
from http.server import SimpleHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import shutil
from socketserver import UnixStreamServer
import subprocess
import sys
from threading import Thread


HERE = Path(__file__).resolve().parent


class CacheHandler(SimpleHTTPRequestHandler):
    def address_string(self):
        return "unix"

    def log_message(self, _format, *_args):
        pass


class Contract:
    def __init__(self, image, scratch, mirror):
        self.image = image
        self.scratch = scratch
        self.mirror = mirror
        self.cache = scratch / "parse-cache"
        self.cache.mkdir()
        self.request = {
            "schema_version": 1,
            "machine": "qemux86-64",
            "layers": [{"project": "Test:Layer", "mount": "test", "subdir": "."}],
            "cache": {"parse": True},
            "local_conf": ('require conf/multilib.conf\nMULTILIBS = "multilib:lib32"\n'
                           'DEFAULTTUNE:virtclass-multilib-lib32 = "x86"\n'),
            "targets": ["obsr-parent:obsr_report", "obsr-leaf-native:obsr_report",
                        "lib32-obsr-leaf:obsr_report", "obsr-skip"],
            "jobs": 2,
        }

    def invoke(self, name, layer, mode="plan", error=None, mirror=None, previous_dir=None,
               socket_dir=None, **overrides):
        work = self.scratch / name
        work.mkdir()
        request = self.request | overrides
        if mode != "plan" and "cache" not in overrides:
            request["cache"] = {}
        command = [
            "podman", "run", "--rm", "-i", "--pull=never", "--network=none",
            "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--userns=keep-id:uid=1000,gid=1000",
            "--user=1000:1000", "-v", f"{work}:/obsr/work:rw",
            "-v", f"{layer}:/obsr/layers/test:ro",
            "-v", f"{self.cache}:/obsr/parse-cache:rw",
            "-v", f"{mirror if mirror is not None else self.mirror}:/obsr/downloads:ro",
        ]
        if previous_dir is not None:
            command += ["-v", f"{previous_dir}:/obsr/previous:ro"]
        if socket_dir is not None:
            command += ["-v", f"{socket_dir}:/obsr/sockets:ro"]
        command += [self.image, mode]
        with (work / "runner.log").open("wb") as log:
            result = subprocess.run(command, input=json.dumps(request).encode(),
                                    stdout=subprocess.PIPE, stderr=log, timeout=180)
        log = (work / "runner.log").read_text(errors="replace")
        if error is not None:
            if result.returncode == 0 or result.stdout or not re.search(error, log, re.I):
                raise AssertionError(f"{name}: expected clean failure matching {error!r}\n{log}")
            return None, log
        if result.returncode != 0:
            raise AssertionError(f"{name}: runner exited {result.returncode}\n{log}")
        subprocess.run([self.scratch / "validate-wire", mode], input=result.stdout, check=True)
        return json.loads(result.stdout), log

    def snapshot(self, src, name):
        return shutil.copytree(src, self.scratch / name, copy_function=os.link)

    def execute(self):
        layer = self.snapshot(HERE / "meta-obsr-test", "layer-original")
        self.request["layers"][0]["commit"] = "a" * 40
        baseline, _ = self.invoke("cold", layer)
        units = keyed(baseline)
        assert units.keys() >= {"obsr-leaf", "obsr-parent", "obsr-leaf:native", "obsr-leaf:lib32"}, units
        assert "obsr-leaf" in units["obsr-parent"]["dependencies"]
        assert baseline["skipped_targets"]["obsr-skip"]["kind"] == "excluded"

        edited = self.snapshot(layer, "layer-edited")
        leaf = edited / "recipes-test/leaf/obsr-leaf.bb"
        old = leaf.read_text()
        leaf.unlink()
        leaf.write_text(old.replace('"hello"', '"changed"', 1))
        changed, log = self.invoke("leaf-changed", edited)
        assert re.search(r"\b[1-9]\d* cached,\s*1 parsed\b", log), log
        assert signatures(changed)["obsr-leaf"] != signatures(baseline)["obsr-leaf"]
        assert signatures(changed)["obsr-parent"] != signatures(baseline)["obsr-parent"]

        previous_dir = self.scratch / "cold/tmp/obsr-sigdata"
        sigdata = {item["unit"]: {
            path.stem: str(path.relative_to(previous_dir))
            for path in (previous_dir / item["unit"]).glob("*.sigdata")
        } for item in baseline["units"]}
        previous = {"units": baseline["units"], "layers": self.request["layers"], "sigdata": sigdata}
        layers = [self.request["layers"][0] | {"commit": "b" * 40}]
        attributed, _ = self.invoke("attributed", edited, previous=previous,
                                    previous_dir=previous_dir, layers=layers)
        cause = keyed(attributed)["obsr-leaf"]["reason"]
        assert {"kind": "variable", "name": "OBSR_TEST_GREETING"} in cause["direct"], cause
        assert cause["origin"] == {"kind": "layer_commit", "layer": "Test:Layer",
                                   "commit": "b" * 40}, cause

        extra = edited / "recipes-test/leaf/obsr-leaf.bbappend"
        extra.write_text('OBSR_TEST_GREETING:append = " appended"\n')
        appended, _ = self.invoke("append-added", edited)
        assert keyed(appended)["obsr-leaf"]["appends"] == [
            {"layer": "Test:Layer", "path": "recipes-test/leaf/obsr-leaf.bbappend"}
        ]
        assert signatures(appended)["obsr-leaf"] != signatures(changed)["obsr-leaf"]
        extra.unlink()
        removed, _ = self.invoke("append-removed", edited)
        assert signatures(removed) == signatures(changed)
        higher, _ = self.invoke("more-jobs", edited, jobs=16)
        assert signatures(changed) == signatures(higher), "changing concurrency changed signatures"
        extra = edited / "recipes-test/leaf/obsr-dangling.bbappend"
        extra.write_text('OBSR_TEST_GREETING = "dangling"\n')
        self.invoke("dangling", edited, error=r"no recipes .*obsr-dangling|obsr-dangling\.bbappend")
        extra.unlink()

        self.invoke("managed-override", layer, error=r"OBSR-managed.*BB_NO_NETWORK",
                    local_conf=self.request["local_conf"] + 'BB_NO_NETWORK = "0"\n')
        self.invoke("invalid-version", layer, error=r"schema_version", schema_version=2)
        self.invoke("invalid-path", layer, error=r"layer subdir",
                    layers=[{"project": "Test:Layer", "mount": "test", "subdir": "../etc"}])
        bad = self.scratch / "empty-mirror"
        bad.mkdir()
        self.invoke("missing-uninative", layer, "build", mirror=bad, error=r"uninative",
                    targets=["obsr-leaf:obsr_report"])
        corrupt = self.scratch / "corrupt-mirror"
        corrupt.mkdir()
        for seed in self.mirror.glob("uninative/*/*.tar.xz"):
            invalid = corrupt / seed.relative_to(self.mirror)
            invalid.parent.mkdir(parents=True, exist_ok=True)
            invalid.write_bytes(b"not a tarball")
        self.invoke("corrupt-uninative", layer, "build", mirror=corrupt,
                    error=r"uninative SHA256 mismatch",
                    targets=["obsr-leaf:obsr_report"])

        built, _ = self.invoke("partial", layer, "build",
                               targets=[f"obsr-{name}:obsr_report"
                                        for name in ("leaf", "fail", "blocked")])
        statuses = {unit["unit"]: unit["status"]["code"] for unit in built["units"]}
        assert statuses == {"obsr-leaf": "succeeded", "obsr-fail": "failed",
                            "obsr-blocked": "blocked"}, statuses

        deployed, _ = self.invoke("deploy", layer, "build", targets=["obsr-deploy:deploy"])
        [artifact] = deployed["artifacts"]
        payload = (self.scratch / "deploy/artifacts" / artifact["path"]).read_bytes()
        assert artifact["unit"] == "obsr-deploy" and payload == b"deploy payload\n"
        assert artifact["size"] == len(payload) and artifact["sha256"] == hashlib.sha256(payload).hexdigest()
        self.restore_sstate(layer, deployed)
        self.invoke("unowned", layer, "build", targets=["obsr-unowned:obsr_report"],
                    error=r"unattributed|unowned|ownership|not-in-a-manifest")

        self.autorev(layer)
        self.spdx_image_and_sdk(layer)

    def restore_sstate(self, layer, cold):
        socket_dir = self.scratch / "sockets"
        socket_dir.mkdir()
        source = self.scratch / "deploy/sstate-cache"
        handler = partial(CacheHandler, directory=source)
        # Bind a relative address so a long checkout path cannot exceed sun_path.
        cwd = Path.cwd()
        try:
            os.chdir(socket_dir)
            server = UnixStreamServer("sstate.sock", handler)
        finally:
            os.chdir(cwd)
        with server:
            serve = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
            serve.start()
            try:
                warm, log = self.invoke("sstate-restored", layer, "build", socket_dir=socket_dir,
                                        cache={"sstate": {"unix": "sstate.sock"}},
                                        targets=["obsr-deploy:deploy"])
            finally:
                server.shutdown()
                serve.join()
        assert re.search(r"obsr-deploy.*do_deploy_setscene.*Succeeded", log), log
        assert warm["artifacts"] == cold["artifacts"], warm

    def autorev(self, stock):
        layer = self.snapshot(stock, "layer-git")
        repo = layer / "source"
        repo.mkdir()
        subprocess.run(["git", "init", "--quiet", "--initial-branch=main", repo], check=True)
        (repo / "hello").write_text("source payload\n")
        subprocess.run(["git", "-C", repo, "add", "hello"], check=True)
        subprocess.run(["git", "-C", repo, "-c", "user.name=Contract",
                        "-c", "user.email=contract@invalid", "commit", "-qm", "fixture"], check=True)
        commit = subprocess.check_output(["git", "-C", repo, "rev-parse", "HEAD"], text=True).strip()
        (layer / "recipes-test/leaf/obsr-autorev.bb").write_text(
            'LICENSE = "CLOSED"\nINHIBIT_DEFAULT_DEPS = "1"\n'
            'SRC_URI = "git:///obsr/layers/test/source;protocol=file;branch=main"\n'
            'SRCREV = "${AUTOREV}"\n'
            'do_obsr_report[depends] += "${PN}:do_fetch"\n'
            'do_obsr_report() {\n    :\n}\naddtask obsr_report after do_fetch\n'
        )
        targets = ["obsr-autorev:obsr_report"]
        # A local file-protocol Git source works without any egress. A dead
        # proxy must not allow falling back to a network route.
        proxy = "http://127.0.0.1:9"
        resolved, _ = self.invoke("resolve", layer, "resolve", targets=targets, proxy=proxy)
        assert resolved["revisions"]["obsr-autorev"] == commit, resolved
        self.invoke("unfrozen", layer, error="AUTOREV|SRCREV", targets=targets)
        pinned, _ = self.invoke("pinned", layer, targets=targets, revisions=resolved["revisions"])
        required = keyed(pinned)["obsr-autorev"].get("downloads", [])
        assert len(required) == 1 and required[0]["filename"].startswith("git2_"), required
        fetched, _ = self.invoke("fetch", layer, "fetch", targets=targets,
                                 proxy=proxy, revisions=resolved["revisions"],
                                 downloads={"obsr-autorev": required})
        assert [record["filename"] for record in fetched["downloads"]] == [
            required[0]["filename"]
        ], fetched

    def spdx_image_and_sdk(self, layer):
        targets = ["core-image-minimal", "core-image-minimal:populate_sdk"]
        small, _ = self.invoke("spdx-image-sdk-2", layer, targets=targets, jobs=2, local_conf="")
        large, _ = self.invoke("spdx-image-sdk-16", layer, targets=targets, jobs=16, local_conf="")
        for report in (small, large):
            assert not report.get("skipped_targets"), report.get("skipped_targets")
            units = keyed(report)
            assert {unit["kind"] for unit in units.values()} >= {"image", "sdk"}
            dependencies = {name: unit.get("dependencies", []) for name, unit in units.items()}
            assert all(dep in units for deps in dependencies.values() for dep in deps)
            tuple(TopologicalSorter(dependencies).static_order())
        assert signatures(small) == signatures(large), "SPDX Image/SDK signatures differ by jobs"


def keyed(report):
    return {unit["unit"]: unit for unit in report["units"]}


def signatures(report):
    return {name: unit["signature"] for name, unit in keyed(report).items()}


if __name__ == "__main__":
    image, scratch, mirror = sys.argv[1:]
    Contract(image, Path(scratch).resolve(), Path(mirror).resolve()).execute()
    print("Offline resolve, plan, fetch and build contracts passed")
