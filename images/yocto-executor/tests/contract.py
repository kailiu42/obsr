# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the real pinned BitBake in an isolated OCI executor."""

from contextlib import contextmanager
import hashlib
from functools import partial
from graphlib import TopologicalSorter
from http.server import SimpleHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import shutil
from socketserver import StreamRequestHandler, UnixStreamServer
import subprocess
import sys
from threading import Thread

from source_contract import source_contract


HERE = Path(__file__).resolve().parent


class CacheHandler(SimpleHTTPRequestHandler):
    def address_string(self):
        return "unix"

    def log_message(self, _format, *_args):
        pass


class ProgressHandler(StreamRequestHandler):
    def handle(self):
        self.server.frames.extend(self.rfile)


@contextmanager
def unix_server(directory, name, handler):
    # Bind a relative address so a long checkout path cannot exceed sun_path.
    cwd = Path.cwd()
    try:
        os.chdir(directory)
        server = UnixStreamServer(name, handler)
    finally:
        os.chdir(cwd)
    with server:
        server.frames = []
        serve = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        serve.start()
        try:
            yield server.frames
        finally:
            server.shutdown()
            serve.join()


class Contract:
    def __init__(self, image, scratch, mirror, bitbake_commit):
        self.image = image
        self.scratch = scratch
        self.mirror = mirror
        self.cache = scratch / "parse-cache"
        self.cache.mkdir()
        self.request = {
            "schema_version": 1,
            "bitbake_commit": bitbake_commit,
            "machine": "qemux86-64",
            "layers": [{"project": "Test:Layer", "mount": "test", "subdir": "."}],
            "cache": {"parse": True},
            "local_conf": ('require conf/multilib.conf\nMULTILIBS = "multilib:lib32"\n'
                           'DEFAULTTUNE:virtclass-multilib-lib32 = "x86"\n'
                           'INHERIT += "obsr-parse-probe"\n'),
            "targets": ["obsr-parent:obsr_report", "obsr-leaf-native:obsr_report",
                        "lib32-obsr-leaf:obsr_report", "obsr-skip"],
            "jobs": 2,
        }

    def invoke(self, name, layer, mode="plan", error=None, mirror=None, previous_dir=None,
               socket_dir=None, mount_bitbake=True, timeout=180, **overrides):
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
        if mount_bitbake:
            command += ["-v", f"{self.scratch / 'bitbake'}:/obsr/bitbake:ro"]
        command += [self.image, mode]
        with (work / "runner.log").open("wb") as log:
            result = subprocess.run(command, input=json.dumps(request).encode(),
                                    stdout=subprocess.PIPE, stderr=log, timeout=timeout)
        log = (work / "runner.log").read_text(errors="replace")
        if error is not None:
            if result.returncode == 0 or result.stdout or not re.search(error, log, re.I):
                raise AssertionError(f"{name}: expected clean failure matching {error!r}\n{log}")
            print(f"{name}: expected rejection", flush=True)
            return None, log
        if result.returncode != 0:
            raise AssertionError(f"{name}: runner exited {result.returncode}\n{log}")
        subprocess.run([self.scratch / "validate-wire", mode], input=result.stdout, check=True)
        print(f"{name}: report decoded", flush=True)
        return json.loads(result.stdout), log

    def snapshot(self, src, name):
        return shutil.copytree(src, self.scratch / name, copy_function=os.link)

    def execute(self):
        layer = self.snapshot(HERE / "meta-obsr-test", "layer-original")
        self.request["layers"][0]["commit"] = "a" * 40
        socket_dir = self.scratch / "plan-sockets"
        socket_dir.mkdir()
        with unix_server(socket_dir, "progress", ProgressHandler) as records:
            baseline, _ = self.invoke("cold", layer, socket_dir=socket_dir)
        assert not records, records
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
        # The event is emitted for all finalizations, including any explicit
        # parseRecipeFile calls after the dependency graph was generated.
        parses = (self.scratch / "leaf-changed/recipe-parses").read_text().splitlines()
        assert parses and all(name.endswith("/obsr-leaf.bb") for name in parses), parses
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
        self.invoke("concurrency-in-signature", layer,
                    error=r"obsr-threads.*do_obsr_report.*BB_NUMBER_THREADS",
                    targets=["obsr-threads:obsr_report"])
        self.invoke("parallel-in-signature", layer,
                    error=r"obsr-threads.*do_obsr_parallel.*PARALLEL_MAKE",
                    local_conf=self.request["local_conf"] +
                    'BB_BASEHASH_IGNORE_VARS:remove = "PARALLEL_MAKE"\n',
                    targets=["obsr-threads:obsr_parallel"])
        self.invoke("excluded-immediate-input", layer,
                    targets=["obsr-threads:obsr_immediate_excluded"])
        self.invoke("immediate-parallel-input", layer,
                    error=r"obsr-threads.*do_obsr_immediate:.*PARALLEL_MAKE",
                    targets=["obsr-threads:obsr_immediate"])
        self.invoke("immediate-threads-input", layer,
                    error=r"obsr-threads.*do_obsr_immediate_threads:.*BB_NUMBER_THREADS",
                    targets=["obsr-threads:obsr_immediate_threads"])
        self.invoke("invalid-version", layer, error=r"schema_version", schema_version=2)
        self.invoke("missing-bitbake", layer, error=r"mount the selected BitBake", mount_bitbake=False)
        self.invoke("wrong-bitbake", layer, error=r"does not match bitbake_commit",
                    bitbake_commit="0" * 40)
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

        socket_dir = self.scratch / "build-sockets"
        socket_dir.mkdir()
        with unix_server(socket_dir, "progress", ProgressHandler) as records:
            built, _ = self.invoke(
                "partial", layer, "build", socket_dir=socket_dir,
                targets=[f"obsr-{name}:obsr_report" for name in ("leaf", "leaf-native", "fail", "blocked")],
                units=["obsr-leaf:native", "obsr-fail", "obsr-blocked"],
            )
        statuses = {unit["unit"]: unit["status"]["code"] for unit in built["units"]}
        assert statuses == {"obsr-leaf:native": "succeeded", "obsr-fail": "failed",
                            "obsr-blocked": "blocked"}, statuses
        progress = [json.loads(line) for line in records]
        assert all(frame["unit"] in statuses for frame in progress), progress
        assert [frame["completed"] for frame in progress if frame["unit"] == "obsr-leaf:native"] == [
            0, 1,
        ], progress
        assert all(frame["total"] == 1 for frame in progress), progress
        assert all(frame["completed"] == 0 for frame in progress
                   if frame["unit"] in {"obsr-fail", "obsr-blocked"}), progress
        logs = self.scratch / "partial/logs"
        assert {path.name for path in logs.iterdir()} == {"obsr-leaf:native.log", "obsr-fail.log"}
        assert b"contract test failure" in (logs / "obsr-fail.log").read_bytes()
        self.image_build(layer)

        deployed, _ = self.invoke("deploy", layer, "build", targets=["obsr-deploy:deploy"])
        [artifact] = deployed["artifacts"]
        payload = (self.scratch / "deploy/artifacts" / artifact["path"]).read_bytes()
        assert artifact["unit"] == "obsr-deploy" and payload == b"deploy payload\n"
        assert artifact["size"] == len(payload) and artifact["sha256"] == hashlib.sha256(payload).hexdigest()
        self.restore_sstate(layer, deployed)
        self.native_pair(layer)
        self.check_policy(layer)
        self.check_dependency_receipts(layer)
        self.invoke("unowned", layer, "build", targets=["obsr-unowned:obsr_report"],
                    error=r"unattributed|unowned|ownership|not-in-a-manifest")

        self.autorev(layer)
        source_contract(self, layer)
        self.spdx_image_and_sdk(layer)

    def image_build(self, layer):
        partial, _ = self.invoke(
            "image-rootfs-partial", layer, "build", local_conf="",
            targets=["obsr-image:rootfs", "obsr-nostamp:obsr_report",
                     "obsr-fail:obsr_report", "obsr-blocked:obsr_report"],
        )
        units = {item["unit"]: item["status"] for item in partial["units"]}
        assert {unit: status["code"] for unit, status in units.items()} == {
            "obsr-image": "succeeded", "obsr-nostamp": "succeeded",
            "obsr-fail": "failed", "obsr-blocked": "blocked",
        }, units
        assert units["obsr-blocked"]["dependency"] == "obsr-fail"
        hash_file = self.scratch / "image-rootfs-partial/nostamp-unihash"
        task_hash = hash_file.read_text().strip()
        signature = hashlib.sha256(json.dumps([["do_obsr_report", task_hash]],
                                              separators=(",", ":")).encode()).hexdigest()
        assert units["obsr-nostamp"]["actual_signature"] == signature, units["obsr-nostamp"]
        assert {(artifact["unit"], Path(artifact["path"]).name)
                for artifact in partial["artifacts"]} == {
            ("obsr-image", "license.manifest"), ("obsr-image", "package.manifest"),
        }, partial
        complete, _ = self.invoke("image-complete", layer, "build", local_conf="",
                                  targets=["obsr-image:populate_lic_deploy"])
        assert all(unit["status"]["code"] == "succeeded" for unit in complete["units"]), complete
        names = {Path(artifact["path"]).name for artifact in complete["artifacts"]}
        assert names >= {"license.manifest", "package.manifest", "image_license.manifest"}, names
        assert any(name.endswith(".elf") for name in names), names

    def native_pair(self, layer):
        targets = ["obsr-tool-native:deploy"]
        first, _ = self.invoke("native-first", layer, "build", targets=targets)
        second, _ = self.invoke("native-second", layer, "build", targets=targets, jobs=8)
        assert first["artifacts"] == second["artifacts"], (first, second)
        [artifact] = first["artifacts"]
        path = artifact["path"]
        assert Path(path).name == "obsr-native-probe", artifact
        for name in ("native-first", "native-second"):
            binary = self.scratch / name / "artifacts" / path
            dynamic = subprocess.check_output(["readelf", "-d", binary], text=True)
            runpath = re.search(r"\(RUNPATH\).*\[([^]]+)\]", dynamic)
            assert runpath and runpath[1].startswith("/obsr/work/tmp/"), dynamic
            if name == "native-first":
                expected = runpath[1]
            else:
                assert runpath[1] == expected, (runpath[1], expected)
        with self.sstate_server("native-first") as socket_dir:
            warm, _ = self.invoke("native-cache-plan", layer, targets=targets, socket_dir=socket_dir,
                                  cache={"sstate": {"unix": "sstate.sock"}})
        unit = keyed(warm)["obsr-tool:native"]
        assert "do_deploy" not in unit.get("missing_sstate", ()), unit

    @contextmanager
    def sstate_server(self, producer):
        socket_dir = self.scratch / f"{producer}-sockets"
        socket_dir.mkdir()
        source = self.scratch / producer / "sstate-cache"
        with unix_server(socket_dir, "sstate.sock", partial(CacheHandler, directory=source)):
            yield socket_dir

    def restore_sstate(self, layer, cold):
        with self.sstate_server("deploy") as socket_dir:
            with unix_server(socket_dir, "progress", ProgressHandler) as records:
                warm, log = self.invoke("sstate-restored", layer, "build", socket_dir=socket_dir,
                                        cache={"sstate": {"unix": "sstate.sock"}},
                                        targets=["obsr-deploy:deploy"], units=["obsr-deploy"])
        assert re.search(r"obsr-deploy.*do_deploy_setscene.*Succeeded", log), log
        assert warm["artifacts"] == cold["artifacts"], warm
        progress = [json.loads(line) for line in records]
        assert progress[-1]["unit"] == "obsr-deploy", progress
        assert progress[-1]["completed"] == progress[-1]["total"] > 0, progress
        path = self.scratch / "sstate-restored/logs/obsr-deploy.log"
        assert b"[do_deploy] setscene completed\n" in path.read_bytes()

    def check_dependency_receipts(self, layer):
        root, dependency = "obsr-check-root", "obsr-check-dependency"
        args = dict(schema_version=2, check_disabled_units=[dependency],
                    targets=[f"{root}:obsr_report"], units=[root])
        marker = f"OBSR check policy: [{dependency}:do_check]"
        cold, log = self.invoke("check-dependency-cold", layer, "build", **args)
        assert f"{marker} skipped_by_policy" in log, log
        with self.sstate_server("check-dependency-cold") as sockets:
            warm, log = self.invoke("check-dependency-warm", layer, "build", **args,
                                    socket_dir=sockets, cache={"sstate": {"unix": "sstate.sock"}})
        assert f"{marker} covered by setscene" in log and f"{marker} skipped_by_policy" not in log, log
        for report in (cold, warm):
            assert {unit: item["status"]["code"] for unit, item in keyed(report).items()} == {
                root: "succeeded",
            }, report
        assert cold == warm, (cold, warm)

    def check_policy(self, layer):
        target, native = "obsr-check", "obsr-check:native"
        args = {
            "units": [target, native],
            "local_conf": self.request["local_conf"] + '\nPACKAGE_CLASSES = "package_deb"\n',
            "targets": ["obsr-check:obsr_report", "obsr-check:package_qa",
                        "obsr-check:obsr_ptest_archive",
                        "obsr-check-native:check", "obsr-check-native:deploy"],
        }
        policy = {"schema_version": 2, "check_disabled_units": [target]}
        self.invoke("check-v1-field", layer, "build", **args, check_disabled_units=[target],
                    error=r"unknown request field: check_disabled_units")
        self.invoke("check-explicit-conflict", layer, "build", **policy, units=args["units"],
                    targets=["virtual/obsr-check:check"],
                    error=r"conflicts with explicitly requested obsr-check:do_check")

        producer = "obsr-check-artifact"
        artifact_args = {"targets": [f"{producer}:deploy"], "units": [producer]}
        report, _ = self.invoke("check-artifact-enabled", layer, "build", **artifact_args)
        assert keyed(report)[producer]["status"]["code"] == "succeeded", report
        [artifact] = report["artifacts"]
        assert artifact["unit"] == producer, artifact
        path = self.scratch / "check-artifact-enabled/artifacts" / artifact["path"]
        assert path.name == "obsr-check-artifact.txt", artifact
        assert path.read_bytes() == b"check-generated deployment\n", artifact
        # Native noexec alone succeeds while dropping the deployment. The
        # policy must reject it instead of accepting this incomplete report.
        missing, _ = self.invoke(
            "check-artifact-noexec", layer, "build", **artifact_args,
            local_conf=self.request["local_conf"] + 'do_check[noexec] = "1"\n',
        )
        assert keyed(missing)[producer]["status"]["code"] == "succeeded", missing
        assert not missing["artifacts"], missing
        self.invoke("check-artifact-rejected", layer, "build", **artifact_args,
                    schema_version=2, check_disabled_units=[producer],
                    error=rf"check policy cannot skip output-producing {producer}:do_check")

        def inspect(name, report, disabled, warm=False):
            assert report["schema_version"] == 1, report
            statuses = {unit: item["status"] for unit, item in keyed(report).items()}
            assert {unit: status["code"] for unit, status in statuses.items()} == {
                target: "succeeded" if disabled else "failed", native: "succeeded",
            }, statuses
            if not disabled:
                assert statuses[target]["details"].startswith("do_check failed"), statuses
            work = self.scratch / name
            for phase in ("pre", "body", "post"):
                assert (work / f"obsr-check-native.check-{phase}").is_file(), (name, phase)
                assert (work / f"obsr-check.check-{phase}").is_file() == (not disabled), (name, phase)
            runner = work / "ptest-archive/opt/obsr-check/ptest/run-ptest"
            assert runner.read_bytes() == b'#!/bin/sh\necho "PASS: obsr-check"\n', name
            assert runner.stat().st_mode & 0o111, name
            logs = {unit: (work / "logs" / f"{unit}.log").read_text() for unit in statuses}
            assert (work / "obsr-check.package-qa").is_file() or (
                warm and "[do_package_qa] setscene completed\n" in logs[target]
            ), logs[target]
            assert [line for line in logs[target].splitlines() if "skipped_by_policy" in line] == (
                ["[do_check] skipped_by_policy"] if disabled else []
            ), logs[target]
            assert "[do_check] completed\n" in logs[native], logs[native]
            assert "skipped_by_policy" not in logs[native], logs[native]
            for unit, log in logs.items():
                deploy = "setscene completed" if warm else "completed"
                assert f"[do_deploy] {deploy}\n" in log, (unit, log)
            outputs = {(item["unit"], Path(item["path"]).name) for item in report["artifacts"]}
            expected_deployments = {(native, "obsr-check-native.txt")}
            if disabled:
                expected_deployments.add((target, "obsr-check.txt"))
                packages = outputs - expected_deployments
                assert all(unit == target and name.endswith(".deb") for unit, name in packages), report
                assert any(re.fullmatch(r"obsr-check-ptest_.+\.deb", name)
                           for _, name in packages), report
                outputs -= packages
            assert outputs == expected_deployments, report
            return {unit: status["actual_signature"] for unit, status in statuses.items()}

        enabled, _ = self.invoke("check-v1-cold", layer, "build", **args)
        expected = inspect("check-v1-cold", enabled, disabled=False)
        disabled, _ = self.invoke("check-v2-cold", layer, "build", **args, **policy)
        assert inspect("check-v2-cold", disabled, disabled=True) == expected
        # Cross the policy boundary in both directions. do_check is independent
        # of deploy, so restoring deploy cannot cover it with native setscene.
        for producer, name, profile, skip, cold in (
            ("check-v1-cold", "check-v2-warm", policy, True, disabled),
            ("check-v2-cold", "check-v1-warm", {}, False, enabled),
        ):
            with self.sstate_server(producer) as socket_dir:
                warm, _ = self.invoke(name, layer, "build", **args, **profile,
                                      socket_dir=socket_dir, cache={"sstate": {"unix": "sstate.sock"}})
            assert inspect(name, warm, disabled=skip, warm=True) == expected
            assert warm["artifacts"] == cold["artifacts"], (warm, cold)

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
        small, _ = self.invoke("spdx-image-sdk-2", layer, targets=targets, jobs=2, local_conf="",
                               timeout=300)
        large, _ = self.invoke("spdx-image-sdk-16", layer, targets=targets, jobs=16, local_conf="",
                               timeout=300)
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
    image, scratch, mirror, bitbake_commit = sys.argv[1:]
    Contract(image, Path(scratch).resolve(), Path(mirror).resolve(), bitbake_commit).execute()
    print("Offline resolve, plan, fetch and build contracts passed")
