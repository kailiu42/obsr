#!/usr/bin/env python3
"""Collect the workflow member of one release acceptance capture.

Usage: python3 workflow.py SETTINGS.json PRIVATE_WORK OUTPUT.json

SETTINGS contains composition, repository, arch, layer, leaf, image,
recipe_path, changed_path (tracked leaf file edited in place), replacement
(absolute path to new file bytes), checkout (private checked-out Git layer),
remote (Git remote name), ref (private refs/heads/...), osc (obsr-osc executable),
osc_config (private authenticated client config), api_url, web_url, storage_state
(Playwright storage from a real login), dependency and expanded_dependency
(the leaf -> dependency -> expanded dependency fixture graph path),
attempt_collector and pre_change (reviewed OBSR-388 executables).
Optional timeout is in seconds.

The attempt collector is called as CALLBACK --request REQUEST --output REPLY.
The private request gives stage, target, terminal installed plan/source identity,
and the independently observed dispatch inventory across all waves. The reply
gives compile_signature (leaf do_compile taskhash from its actual compile wave,
which may precede the terminal installed plan) and attempts. Each attempt gives
plan_id, job_id, attempt, backend (observed worker class), exit_code, log_complete, log_path
(complete raw log file below PRIVATE_WORK), and compile_starts. Each start
gives unit, signature (taskhash), and setscene. Include every compile start
with multiplicity from the full executor runqueue observations, including
starts outside the assigned leaf. Public per-unit _log output is bounded
and does not replace complete attempt logs. The callback must fail on a
missing/truncated log or an unclassified compile event, not report zero starts.

Before editing or pushing the child, the helper calls PRE_CHANGE --request
REQUEST with the same baseline build request. This callback must wait for and
archive the old signed publication, start the live publication sampler and
confirm it is sampling the old snapshot before returning zero. The driver
owns sampler teardown and waits for the new publication after this helper.

The driver is responsible for provisioning, pushing the initial layer, login,
retaining/reviewing private records, and cleanup of OBSR resources. This helper
does not provision or cancel builds. Never publish PRIVATE_WORK or SETTINGS.
"""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlencode


class CaptureError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise CaptureError(message)


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream)
        stream.write("\n")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def summarize_log(path):
    digest = hashlib.sha256()
    size = 0
    require(path.is_file() and not path.is_symlink(), "log must be a regular file")
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
            size += len(block)
    require(size > 0, "empty archived build log")
    return {"log_bytes": size, "log_sha256": digest.hexdigest()}


class Collector:
    def __init__(self, settings, work):
        self.settings = settings
        self.work = work
        self.checkout = Path(settings["checkout"]).resolve(strict=True)
        self.changed_path = settings["changed_path"]
        self.project = settings["composition"]
        self.repo = settings["repository"]
        self.arch = settings["arch"]
        self.layer = settings["layer"]
        self.leaf = settings["leaf"]
        self.image = settings["image"]
        self.timeout = settings.get("timeout", 1800)
        require(
            isinstance(self.timeout, int) and 1 <= self.timeout <= 86400,
            "timeout must be in 1–86400 seconds",
        )
        require(self.leaf != self.image, "leaf and image must be different units")
        self.osc = [
            settings["osc"], "-A", settings["api_url"], "--config", settings["osc_config"]
        ]
        self.env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

    def run(self, label, command, archive=None):
        # Persist only to the private archive. Git remotes, logs and command
        # diagnostics can contain lab-only material.
        with (self.work / f"{label}.stderr").open("ab") as stderr:
            if archive is None:
                result = subprocess.run(
                    command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=stderr,
                    env=self.env, timeout=self.timeout, check=False,
                )
                output = result.stdout
            else:
                with archive.open("wb") as stdout:
                    result = subprocess.run(
                        command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                        env=self.env, timeout=self.timeout, check=False,
                    )
                output = None
        require(result.returncode == 0, f"{label} failed; see the private archive")
        return output

    def git(self, label, *args):
        return self.run(label, ["git", "--literal-pathspecs", "-C", str(self.checkout), *args])

    def cli_xml(self, label, *args):
        path = self.work / f"{label}.xml"
        self.run(label, [*self.osc, "yocto", "--xml", *args], path)
        return ET.parse(path).getroot()

    def config(self, stage):
        root = self.cli_xml(f"{stage}-config", "config", self.project)
        require(root.tag == "config" and root.text and root.text.strip(), "missing Yocto config")
        return sha256(root.text.encode())

    def sync_and_plan(self, stage):
        timeout = str(max(1, self.timeout - 1))
        sync = self.cli_xml(f"{stage}-sync", "sync", self.layer, "--wait", "--timeout", timeout)
        require(sync.tag == "sync" and sync.get("state") == "idle", "source sync did not settle")
        plan = self.cli_xml(
            f"{stage}-plan", "plan", self.project, "--repository", self.repo,
            "--arch", self.arch, "--wait", "--timeout", timeout,
        )
        targets = plan.findall("target")
        require(plan.tag == "plan" and plan.get("state") == "complete" and len(targets) == 1,
                "scoped CLI plan did not complete")
        target = targets[0]
        require(target.get("repository") == self.repo and target.get("arch") == self.arch,
                "CLI plan receipt is outside the selected target")
        return sync.get("state"), {
            "repository": target.get("repository"),
            "arch": target.get("arch"),
            "requested_generation": int(target.attrib["generation"]),
            "state": plan.get("state"),
        }

    def submit(self, baseline, browser):
        parts = self.changed_path.split("/")
        require(
            all(part not in ("", ".", "..", ".git") for part in parts)
            and PurePosixPath(self.changed_path).parent == PurePosixPath(
                self.settings["recipe_path"]
            ).parent,
            "the one content edit must belong to the fixture leaf recipe directory",
        )
        ref = self.settings["ref"]
        remote = self.settings["remote"]
        require(ref.startswith("refs/heads/") and re.fullmatch(r"[A-Za-z0-9_.-]+", remote)
                and not remote.startswith("-"), "expected a named Git remote and private branch")
        self.git("validate-ref", "check-ref-format", ref)
        require(not self.git("status", "status", "--porcelain", "-z"), "fixture checkout is dirty")
        head = self.git("before-head", "rev-parse", "--verify", "HEAD").decode().strip()
        require(head == baseline, "fixture checkout moved during the baseline build")
        previous = self.git("remote-before", "ls-remote", "--exit-code", "--refs", remote, ref)
        require(previous == f"{baseline}\t{ref}\n".encode(), "remote branch is not at baseline")

        path = self.checkout / self.changed_path
        require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode),
                "changed path must be a tracked regular file without symlinks")
        self.git("track-leaf", "ls-files", "--error-unmatch", "--", self.changed_path)
        replacement = Path(self.settings["replacement"]).read_bytes()
        require(replacement != path.read_bytes(), "replacement does not change the fixture")
        path.write_bytes(replacement)
        self.git("commit-child", "commit", "-m", "Change release fixture leaf content",
                 "--only", "--", self.changed_path)
        child = self.git("child-parents", "rev-list", "--parents", "-n", "1", "HEAD").decode().split()
        require(len(child) == 2 and child[1] == baseline, "expected one direct Git child")
        changed = self.git(
            "child-diff", "diff-tree", "--no-commit-id", "-r", "--raw", "-z",
            "--no-renames", baseline, child[0],
        ).decode().split("\0")
        require(len(changed) == 3 and changed[1] == self.changed_path and not changed[2],
                "expected exactly one changed Git path")
        old_mode, new_mode, old_blob, new_blob, change = changed[0].split()
        require(change == "M" and old_mode == ":" + new_mode and old_blob != new_blob,
                "Git child changed more than file content")
        browser.submitted(child[0])
        self.git("push-child", "push", remote, f"{child[0]}:{ref}")
        pushed = self.git("remote-after", "ls-remote", "--exit-code", "--refs", remote, ref)
        require(pushed == f"{child[0]}\t{ref}\n".encode(), "Git child was not submitted")
        return child[0], child[1:], [{"status": change, "path": changed[1]}]

    def check_installed(self, stage, build, *, converged):
        query = urlencode({"repository": self.repo, "arch": self.arch})
        source = f"/source/{quote(self.project, safe='')}/_yocto/plan?{query}"
        path = self.work / f"{stage}-installed.xml"
        self.run(f"{stage}-installed", [*self.osc, "api", source], path)
        root = ET.parse(path).getroot()
        expected = str(build["generation"])
        identity = {
            "repository": self.repo, "arch": self.arch,
            "installed": expected, "id": str(build["plan_id"]),
        }
        if converged:
            identity.update(requested=expected, phase="idle")
        targets = root.findall("target")
        require(
            root.tag == "yoctoplans" and len(targets) == 1
            and all(targets[0].get(key) == value for key, value in identity.items()),
            "public target no longer reports the observed plan",
        )

    def public_results(self, stage, build):
        self.check_installed(f"{stage}-before-results", build, converged=True)
        root_path = f"/build/{quote(self.project, safe='')}"
        query = urlencode({"repository": self.repo, "arch": self.arch})
        path = self.work / f"{stage}-results.xml"
        self.run(f"{stage}-results", [*self.osc, "api", f"{root_path}/_result?{query}"], path)
        root = ET.parse(path).getroot()
        targets = [
            row for row in root.findall("result")
            if (row.get("project"), row.get("repository"), row.get("arch"))
            == (self.project, self.repo, self.arch)
        ]
        require(root.tag == "resultlist" and len(targets) == 1, "missing scoped build result")
        result = targets[0]
        require(result.get("dirty") != "true", "scoped build result is dirty")
        units = {}
        for name, unit in [("leaf", self.leaf), ("image", self.image)]:
            rows = [row for row in result.findall("status") if row.get("package") == unit]
            require(len(rows) == 1 and rows[0].get("code") == "succeeded",
                    f"terminal {name} build did not succeed")
            build_path = "/".join(quote(part, safe="") for part in [self.repo, self.arch, unit])
            archive = self.work / f"{stage}-{name}.log"
            self.run(f"{stage}-{name}", [*self.osc, "api", f"{root_path}/{build_path}/_log?last"],
                     archive)
            units[unit] = {"code": rows[0].get("code"), **summarize_log(archive)}
        self.check_installed(f"{stage}-after-results", build, converged=True)
        return units

    def build(self, stage, browser, source_commit):
        settled = browser["settled"]
        attribution = browser["attribution"]
        require(settled["source_commit"] == source_commit
                and attribution["source_commit"] == source_commit,
                "build and UI did not observe the submitted Git commit")
        units = self.public_results(stage, settled)
        request = self.work / f"{stage}-attempts-request.json"
        reply = self.work / f"{stage}-attempts-reply.json"
        write_json(request, {
            "stage": stage,
            "composition": self.project,
            "repository": self.repo,
            "arch": self.arch,
            "layer": self.layer,
            "leaf": self.leaf,
            "image": self.image,
            **settled,
        })
        self.run(f"{stage}-attempts", [
            self.settings["attempt_collector"], "--request", str(request), "--output", str(reply)
        ], self.work / f"{stage}-attempts.stdout")
        backend = read_json(reply)
        attempts = []
        for entry in backend["attempts"]:
            path = Path(entry["log_path"])
            require(path.is_absolute() and path.resolve(strict=True).is_relative_to(self.work),
                    "executor log must be in the private archive")
            attempts.append({
                **{key: entry[key] for key in (
                    "plan_id", "job_id", "attempt", "backend", "exit_code", "log_complete",
                )},
                **summarize_log(path),
                "compile_starts": [
                    {key: start[key] for key in ("unit", "signature", "setscene")}
                    for start in entry["compile_starts"]
                ],
            })
        require(attempts, "reviewed callback returned no actual executor attempts")
        return {
            **settled,
            "compile_signature": backend["compile_signature"],
            "artifact_results": units,
            "attempts": attempts,
        }

    def why(self, plan, source_commit):
        require(plan["source_commit"] == source_commit,
                "attribution plan did not observe the submitted Git commit")
        self.check_installed("before-why", plan, converged=False)
        why = self.cli_xml("why", "why", self.project, self.repo, self.arch, self.leaf)
        diff = self.cli_xml(
            "compile-why", "why", self.project, self.repo, self.arch, self.leaf,
            "--task", "do_compile",
        )
        self.check_installed("after-why", plan, converged=False)
        require(why.tag == "why" and why.findtext("root") == self.leaf and why.findall("direct"),
                "osc why did not attribute the change to the fixture leaf")
        require(diff.tag == "sigdiff" and diff.text and diff.text.strip(),
                "osc why --task returned no signature difference")
        return {
            "why_plan_id": plan["plan_id"],
            "root": why.findtext("root"),
            "direct_causes": len(why.findall("direct")),
            "compile_diff_sha256": sha256(diff.text.strip().encode()),
        }

    def collect(self):
        toplevel = self.git("layer-toplevel", "rev-parse", "--show-toplevel").decode().strip()
        require(Path(toplevel).resolve() == self.checkout, "checkout must be the private layer root")
        baseline = self.git("baseline-head", "rev-parse", "--verify", "HEAD").decode().strip()
        cli = {"config_before_sha256": self.config("before")}
        cli["baseline_sync"], cli["before_plan"] = self.sync_and_plan("before")
        with Browser(self, "before", None) as browser:
            browser.receipt(cli["before_plan"], baseline)
            before_view = browser.result()
        before = self.build("before", before_view, baseline)
        baseline_generation = before["generation"]
        self.run("pre-change", [
            self.settings["pre_change"], "--request", str(self.work / "before-attempts-request.json"),
        ], self.work / "pre-change.stdout")

        with Browser(self, "after", baseline_generation) as browser:
            browser.ready()
            changed, parents, files = self.submit(baseline, browser)
            # `why` reads the current plan. Capture the changed leaf's
            # attribution before a same-commit replan replaces it, without
            # dropping the independent sync/plan --wait receipts.
            with ThreadPoolExecutor(max_workers=1) as executor:
                pending = executor.submit(self.sync_and_plan, "after")
                cli.update(self.why(browser.attribution_plan(pending), changed))
                cli["changed_sync"], cli["after_plan"] = pending.result()
            browser.receipt(cli["after_plan"], changed)
            after_view = browser.result()
        cli["config_after_sha256"] = self.config("after")
        after = self.build("after", after_view, changed)

        return {
            **{key: self.settings[key] for key in (
                "composition", "repository", "arch", "layer", "leaf", "image",
                "recipe_path", "changed_path",
            )},
            "backend": after["attempts"][0]["backend"],
            "baseline_commit": baseline,
            "changed_commit": changed,
            "baseline_generation": baseline_generation,
            "generation": after["generation"],
            "changed_parents": parents,
            "changed_files": files,
            "before": before,
            "after": after,
            "cli": cli,
            "browser": {
                "before": before_view["attribution"],
                "after": after_view["attribution"],
                **{key: after_view[key] for key in (
                    "changed_root", "compile_diff_sha256", "graph", "progress",
                )},
            },
        }


class Browser:
    def __init__(self, collector, stage, baseline_generation):
        self.directory = collector.work / f"{stage}-browser"
        self.directory.mkdir()
        metadata = self.directory / "settings.json"
        write_json(metadata, {
            **{key: collector.settings[key] for key in (
                "composition", "repository", "arch", "layer", "leaf", "image", "web_url",
                "storage_state", "recipe_path", "dependency", "expanded_dependency",
            )},
            "changed": stage == "after",
            "baseline_generation": baseline_generation,
            "timeout": collector.timeout,
        })
        script = Path(__file__).resolve().with_name("workflow-browser.mjs")
        with (self.directory / "browser.stderr").open("wb") as stderr:
            self.process = subprocess.Popen(
                ["node", str(script), str(metadata)], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=stderr,
            )
        self.timeout = collector.timeout

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def ready(self):
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            require(self.process.poll() is None, "live browser failed; see the private archive")
            if (self.directory / "ready").is_file():
                return
            time.sleep(0.25)
        raise CaptureError("live browser never reached the installed plan UI")

    def publish(self, name, content):
        path = self.directory / f"{name}.tmp"
        write_json(path, content)
        path.rename(self.directory / f"{name}.json")

    def submitted(self, source_commit):
        self.publish("submitted", {"source_commit": source_commit})

    def receipt(self, plan, source_commit):
        self.publish("receipt", {
            "requested_generation": plan["requested_generation"],
            "source_commit": source_commit,
        })

    def attribution_plan(self, pending):
        path = self.directory / "attribution-plan.json"
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            if pending.done():
                pending.result()  # Report sync/plan failure instead of waiting for attribution.
            require(self.process.poll() is None, "live browser failed; see the private archive")
            if path.is_file():
                return read_json(path)
            time.sleep(0.1)
        raise CaptureError("browser did not observe the changed commit's attribution plan")

    def result(self):
        require(self.process.wait(timeout=self.timeout) == 0,
                "live browser collection failed; see the private archive")
        return read_json(self.directory / "browser.json")


def main():
    require(len(sys.argv) == 4, __doc__.splitlines()[2])
    os.umask(0o077)
    settings, work, output = (Path(value).resolve() for value in sys.argv[1:])
    work.mkdir()
    result = Collector(read_json(settings), work).collect()
    write_json(output, result)


if __name__ == "__main__":
    try:
        main()
    except CaptureError as error:
        sys.exit(f"yocto workflow: {error}")
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, ET.ParseError):
        sys.exit("yocto workflow: invalid input or collection error; see the private archive")
