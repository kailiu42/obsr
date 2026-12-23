"""Exercise an extracted deploy.sh against a local Git repo and stub services."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TARGETS = {name: f"sha256:{i:064x}" for i, name in enumerate(
    ("admin", "backend", "publisher", "api", "webui", "service-runner", "source-services"),
    start=1,
)}
MARKER = Path("deploy/staging/deployer-cronjob.yaml")
SEED = Path("deploy/staging/seed/seed.sh")

# This stub records what the deployer would send to Helm or GHCR. Unknown
# commands are errors, including Helm 3's --all (Helm 4 removed it).
STUB = """#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import sys

kind, args = Path(sys.argv[0]).name, sys.argv[1:]
scenario = json.loads(os.environ["DEPLOYER_TEST_SCENARIO"])
event = [kind, *args]
if kind == "seed" or (kind == "helm" and args[0] == "upgrade"):
    event.append(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip())
with open(os.environ["DEPLOYER_TEST_LOG"], "a") as log:
    print(json.dumps(event), file=log)

if kind == "registry" and len(args) == 2 and args[0] == "kailiu42":
    result = scenario["images"].get(args[1], [])
    if result == "error":
        print("registry unavailable", file=sys.stderr)
        sys.exit(17)
    print("\\n".join(result))
elif kind == "helm" and args == [
    "list", "--namespace", "obsr-staging", "--filter", "^obsr$", "--output", "json"
]:
    if scenario["status"] == "api-error":
        print("forbidden", file=sys.stderr)
        sys.exit(1)
    print(json.dumps([] if scenario["status"] is None else [
        {"name": "obsr", "namespace": "obsr-staging", "status": scenario["status"]}
    ]))
elif kind == "helm" and args == [
    "get", "values", "obsr", "--namespace", "obsr-staging", "--output", "json"
]:
    print(json.dumps({"api": {"image": {"tag": scenario["current_tag"]}}}))
elif kind == "helm" and args[0] == "upgrade":
    sys.exit(scenario["upgrade_exit"])
elif kind == "seed" and not args:
    sys.exit(scenario["seed_exit"])
else:
    sys.exit(f"unexpected command: {kind} {args}")
"""


class DeployerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="deployer-contract-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.repo = cls.root / "repo"
        cls.repo.mkdir()
        cls.bin = cls.root / "bin"
        cls.bin.mkdir()
        for name in ("helm", "registry", "seed"):
            command = cls.bin / name
            command.write_text(STUB, encoding="utf-8")
            command.chmod(0o755)
        cls.env = {
            **os.environ,
            "PATH": f"{cls.bin}:{os.environ['PATH']}",
            "HOME": str(cls.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{cls.repo.as_uri()}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/kailiu42/obsr.git",
        }

        def git(*args):
            return subprocess.check_output(
                ["git", "-C", cls.repo, *args], text=True, env=cls.env
            ).strip()

        def commit(message):
            git("commit", "--quiet", "--allow-empty", "-m", message)
            return git("rev-parse", "HEAD")

        git("init", "--quiet", "--initial-branch=main")
        git("config", "user.name", "Deployer Contract")
        git("config", "user.email", "deployer@example.invalid")
        git("config", "uploadpack.allowFilter", "true")
        checker = cls.repo / "deploy/container/check-image-tags.sh"
        checker.parent.mkdir(parents=True)
        checker.write_text('exec registry "$@"\n', encoding="utf-8")
        git("add", ".")
        cls.outside_window = commit("outside the 20-commit window")
        older_candidates = []
        for i in range(18):
            cls.before_feature = commit(f"before feature {i}")
            older_candidates.append(cls.before_feature)
        cls.before_window = older_candidates[0]
        marker = cls.repo / MARKER
        marker.parent.mkdir(parents=True)
        marker.touch()
        git("add", MARKER)
        cls.feature = commit("introduce staging deployer")
        git("checkout", "--quiet", "-b", "topic")
        cls.side_commit = commit("topic change")
        git("checkout", "--quiet", "main")
        seed = cls.repo / SEED
        seed.parent.mkdir()
        seed.write_text("exec seed\n", encoding="utf-8")
        git("add", SEED)
        cls.previous = commit("first-parent change")
        git("merge", "--quiet", "--no-ff", "--no-edit", "topic")
        cls.head = git("rev-parse", "HEAD")
        cls.candidates = [cls.head, cls.previous, cls.feature, *reversed(older_candidates[1:])]

    def deploy(self, *, images=None, current=None, status=None, upgrade_exit=0, seed_exit=0):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            log = Path(scratch) / "calls.jsonl"
            result = subprocess.run(
                ["bash", self.script],
                cwd=scratch,
                env={
                    **self.env,
                    "TMPDIR": scratch,
                    "DEPLOYER_TEST_LOG": str(log),
                    "DEPLOYER_TEST_SCENARIO": json.dumps({
                        "status": status if status is not None else ("deployed" if current else None),
                        "current_tag": f"sha-{current}" if current else None,
                        "images": {
                            f"sha-{commit}": (
                                [f"{target} {TARGETS[target]}" for target in targets]
                                if targets != "error" else targets
                            )
                            for commit, targets in (images or {}).items()
                        },
                        "upgrade_exit": upgrade_exit,
                        "seed_exit": seed_exit,
                    }),
                },
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.calls = [json.loads(line) for line in log.read_text().splitlines()]
        self.result = result

    def assert_checked(self, *commits):
        tags = [call[2] for call in self.calls if call[0] == "registry"]
        self.assertEqual(tags, [f"sha-{commit}" for commit in commits])

    def assert_deployed(self, commit):
        self.assertEqual(self.result.returncode, 0, self.result.stdout + self.result.stderr)
        self.assert_release_then_seed(commit)

    def assert_release_then_seed(self, commit):
        self.assertEqual(self.calls[-1], ["seed", commit])
        self.assertEqual(sum(call[0] == "seed" for call in self.calls), 1)
        self.assertEqual(self.calls[-2][:2], ["helm", "upgrade"])
        upgrades = [call[2:] for call in self.calls if call[:2] == ["helm", "upgrade"]]
        self.assertEqual(len(upgrades), 1)
        *args, checkout = upgrades[0]
        self.assertEqual(checkout, commit)
        self.assertEqual(args[:5], [
            "--install", "obsr", "deploy/helm/obsr", "--namespace", "obsr-staging",
        ])
        values = [args[i + 1] for i, arg in enumerate(args) if arg == "-f"]
        self.assertEqual(values, ["deploy/helm/obsr/values-staging.yaml", "/etc/obsr-site/values.yaml"])
        self.assertEqual(args[-3:], ["--wait", "--timeout", "10m"])
        self.assertNotIn("--rollback-on-failure", args)
        pins = [args[i + 1] for i, arg in enumerate(args) if arg == "--set-string"]
        roles = {
            "migrations": "admin", "api": "api", "webui": "webui", "publisher": "publisher",
            "srcstore": "backend", "repostore": "backend", "scheduler": "backend",
            "dispatcher": "backend", "signer": "backend",
        }
        expected = ["global.image.registry=ghcr.io/kailiu42"]
        for role, target in roles.items():
            expected.extend([
                f"{role}.image.name={target}",
                f"{role}.image.tag=sha-{commit}",
                f"{role}.image.digest={TARGETS[target]}",
            ])
        self.assertCountEqual(pins, expected)

    def assert_rejected(self, diagnostic):
        self.assertNotEqual(self.result.returncode, 0, self.result.stdout)
        self.assertIn(diagnostic, self.result.stderr)
        self.assertFalse(any(call[:2] == ["helm", "upgrade"] for call in self.calls))

    def test_first_install_at_ready_head(self):
        self.deploy(images={self.head: TARGETS})
        self.assert_deployed(self.head)
        self.assert_checked(self.head)

    def test_head_not_published_uses_latest_ready_first_parent(self):
        self.deploy(images={self.side_commit: TARGETS, self.previous: TARGETS}, current=self.feature)
        self.assert_deployed(self.previous)
        self.assert_checked(self.head, self.previous)

    def test_head_with_six_of_seven_images_is_incomplete(self):
        incomplete = set(TARGETS) - {"source-services"}
        self.deploy(images={self.head: incomplete, self.previous: TARGETS}, current=self.feature)
        self.assert_deployed(self.previous)
        self.assert_checked(self.head, self.previous)

    def test_ready_current_revision_is_reapplied(self):
        self.deploy(images={self.previous: TARGETS, self.feature: TARGETS}, current=self.previous)
        self.assert_deployed(self.previous)
        self.assert_checked(self.head, self.previous)

    def test_incomplete_current_revision_blocks_downgrade(self):
        self.deploy(images={self.previous: ["api"], self.feature: TARGETS}, current=self.previous)
        self.assert_rejected("refusing to deploy an older commit")
        self.assert_checked(self.head, self.previous)

    def test_failed_revision_is_also_a_deployment_floor(self):
        self.deploy(images={self.feature: TARGETS}, current=self.previous, status="failed")
        self.assert_rejected("refusing to deploy an older commit")
        self.assert_checked(self.head, self.previous)

    def test_ready_head_upgrades_installation_older_than_candidate_window(self):
        self.deploy(images={self.head: TARGETS}, current=self.outside_window)
        self.assert_deployed(self.head)
        self.assert_checked(self.head)

    def test_old_installation_does_not_expand_candidate_window(self):
        self.deploy(images={self.before_window: TARGETS}, current=self.outside_window)
        self.assert_rejected("No eligible commit has all seven images")
        self.assert_checked(*self.candidates)

    def test_ready_head_does_not_bypass_unverified_deployment_floor(self):
        for current in (self.side_commit, "f" * 40):
            with self.subTest(current=current):
                self.deploy(images={self.head: TARGETS}, current=current)
                self.assert_rejected("on main's first-parent history")
                self.assert_checked()

    def test_registry_error_is_not_an_unpublished_tag(self):
        self.deploy(images={self.head: "error", self.previous: TARGETS})
        self.assert_rejected("Image readiness check failed")
        self.assertIn("registry unavailable", self.result.stderr)
        self.assert_checked(self.head)

    def test_duplicate_target_does_not_count_as_another_image(self):
        incomplete = [name for name in TARGETS if name != "source-services"] + ["api"]
        self.deploy(images={self.head: incomplete})
        self.assert_rejected("Invalid or duplicate digest for api")
        self.assert_checked(self.head)

    def test_no_ready_candidate_fails(self):
        self.deploy()
        self.assert_rejected("No eligible commit has all seven images")
        self.assert_checked(self.head, self.previous, self.feature)

    def test_first_install_cannot_use_pre_feature_chart(self):
        self.deploy(images={self.before_feature: TARGETS})
        self.assert_rejected("No eligible commit has all seven images")
        self.assert_checked(self.head, self.previous, self.feature)

    def test_pending_release_requires_manual_recovery(self):
        for status in ("pending-install", "pending-upgrade", "pending-rollback"):
            with self.subTest(status=status):
                self.deploy(images={self.head: TARGETS}, status=status)
                self.assert_rejected(f"is {status}; see deploy/staging/README.md")
                self.assert_checked()

    def test_release_lookup_failure_is_not_first_install(self):
        self.deploy(status="api-error", images={self.head: TARGETS})
        self.assert_rejected("Could not list the obsr Helm release")
        self.assert_checked()

    def test_release_requires_full_commit_tag(self):
        self.deploy(current="abcd", images={self.head: TARGETS})
        self.assert_rejected("must have an api.image.tag of sha-<40 hex>")
        self.assert_checked()

    def test_helm_upgrade_failure_is_propagated(self):
        self.deploy(images={self.head: TARGETS}, upgrade_exit=23)
        self.assertEqual(self.result.returncode, 23)
        self.assertEqual(self.calls[-1][:2], ["helm", "upgrade"])
        self.assertFalse(any(call[0] == "seed" for call in self.calls))
        self.assert_checked(self.head)

    def test_seed_failure_is_propagated_after_helm(self):
        self.deploy(images={self.head: TARGETS}, seed_exit=37)
        self.assertEqual(self.result.returncode, 37)
        self.assertIn("Staging seed failed after deployment", self.result.stderr)
        self.assert_release_then_seed(self.head)

    def test_missing_seed_script_is_reported_after_helm(self):
        self.deploy(images={self.feature: TARGETS}, current=self.feature)
        self.assertNotEqual(self.result.returncode, 0)
        self.assertIn(f"Deployed {self.feature}, but it does not contain {SEED}", self.result.stderr)
        self.assertEqual(self.calls[-1][:2], ["helm", "upgrade"])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} PATH_TO_EXTRACTED_DEPLOY_SH")
    DeployerContract.script = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main(verbosity=2)
