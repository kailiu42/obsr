"""Exercise both extracted deployment entrypoints against a local Git repo."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[4]
IMAGE_CHECK = REPO_ROOT / "deploy/container/check-image-tags.sh"
IMAGE_WORKFLOW = REPO_ROOT / ".github/workflows/images.yml"


def read_target_list(path, pattern):
    matches = re.findall(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"{path}: expected exactly one image target list matching {pattern!r}")
    return matches[0]


RELEASE_TARGETS = read_target_list(IMAGE_CHECK, r"^for target in ([^;\n]+); do$").split()
TARGETS = {name: f"sha256:{i:064x}" for i, name in enumerate(RELEASE_TARGETS, start=1)}
NO_ELIGIBLE = ("No eligible commit has a Staging deployer contract and all required images "
               "in the first-parent 20-commit window.")
UNAPPROVED_PESIGN = "Staging pesign policy does not match an approved allowlist"
CONTRACT = Path("deploy/staging/deployer-contract.json")
MARKER = Path("deploy/staging/deployer-cronjob.yaml")
CHECKER = IMAGE_CHECK.relative_to(REPO_ROOT)
SEED = Path("deploy/staging/seed/seed.sh")
PESIGN_PREFLIGHT = SEED.with_name("pesign-preflight.sh")
PESIGN_TARGET = {"project": "openSUSE:Leap:16.0", "package": "kernel"}
VERIFY_PROJECT = "openSUSE:Leap:16.0:Verify"
FULL_PESIGN_POLICY = [PESIGN_TARGET] + [
    {"project": VERIFY_PROJECT, "package": package}
    for package in ("systemd", "kernel-source", "kernel-source:kernel-default", "kernel-source:kernel-azure",
                    "kernel-source:kernel-kvmsmall", "kernel-source:kernel-rt")
]
LEGACY_POLICY = {"packages": [PESIGN_TARGET], "probeProjects": [PESIGN_TARGET["project"]]}
FULL_POLICY = {"packages": FULL_PESIGN_POLICY, "probeProjects": [PESIGN_TARGET["project"], VERIFY_PROJECT]}
ROLES = {
    "migrations": "admin", "api": "api", "mcp": "mcp", "webui": "webui",
    "publisher": "publisher",
    "srcstore": "backend", "repostore": "backend", "scheduler": "backend",
    "dispatcher": "backend", "signer": "backend", "planner": "planner",
}
EXPANDED_TARGETS = TARGETS | {"publisher-v2": f"sha256:{len(TARGETS) + 1:064x}"}
SEED_ASSETS = ("base.lock", "sources.lock", "slfo.xml", "backports.xml", "leap.xml",
               "home.xml", "slfo.prjconf", "backports.prjconf", "prjconf")
LOCK = "obsr-staging-deploy-lock"
NIGHTLY = "obsr-staging-deployer"
JOB = "operator-chose-this-name"
PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
PVC_NAMES = [
    "data-obsr-postgresql-0", "data-obsr-valkey-0",
    "data-obsr-srcstore-main-0", "data-obsr-repostore-main-0",
]


def write_contract(repo, *, targets=TARGETS, roles=ROLES, policies=(LEGACY_POLICY, FULL_POLICY)):
    (repo / CONTRACT).write_text(json.dumps({
        "version": 1,
        "targets": list(targets),
        "roles": [
            {"role": role, "target": target, "mode": "digest-only" if role == "planner" else "tag-and-digest"}
            for role, target in roles.items()
        ],
        "pesignPolicies": list(policies),
    }), encoding="utf-8")


def write_checker(repo, version, targets):
    (repo / CHECKER).write_text(f'exec registry {version} {" ".join(targets)} -- "$@"\n', encoding="utf-8")


# This stub records what the deployer would send to Helm or GHCR. Unknown
# commands are errors, including Helm 3's --all (Helm 4 removed it).
STUB = """#!/usr/bin/env python3
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

kind, args = Path(sys.argv[0]).name, sys.argv[1:]
scenario = json.loads(os.environ["DEPLOYER_TEST_SCENARIO"])
if kind == "registry":
    separator = args.index("--")
    checker_version, *checker_targets = args[:separator]
    args = args[separator + 1:]
event = [kind, *args]
if kind == "registry":
    event.append(checker_version)
if kind in ("registry", "seed", "pesign-preflight") or (kind == "helm" and args[0] in ("template", "upgrade")):
    event.append(subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip())
log_path = Path(os.environ["DEPLOYER_TEST_LOG"])
with log_path.open("a") as log:
    print(json.dumps(event), file=log)
if "expected_proxy_env" in scenario:
    actual = {key: os.environ[key] for key in scenario["proxy_keys"] if key in os.environ}
    if actual != scenario["expected_proxy_env"]:
        sys.exit(f"{kind} received unexpected proxy environment: {actual!r}")

if kind == "helm" and args[0] in ("template", "upgrade") and "chart_fixture" in scenario:
    chart = Path(args[2] if args[0] == "template" else args[3])
    if (chart / "Chart.yaml").read_text() != scenario["chart_fixture"]:
        sys.exit("Helm did not use the selected revision's chart")

if kind == "registry" and len(args) == 3 and args[0] == "kailiu42" and args[2] == "--report-missing":
    raw_reports = scenario["raw_reports"]
    if args[1] in raw_reports:
        print(raw_reports[args[1]])
        sys.exit(0)
    result = scenario["images"].get(args[1], [])
    if result == "error":
        print("registry unavailable", file=sys.stderr)
        sys.exit(17)
    reported = {line.split()[0] for line in result}
    print("\\n".join([*result, *(f"{target} missing" for target in checker_targets if target not in reported)]))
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
elif kind == "helm" and args[0] == "template":
    values = Path(args[max(i for i, arg in enumerate(args) if arg == "-f") + 1])
    if values.read_text() != "fixture site values\\n":
        sys.exit("Staging site values were not carried to the Helm render")
    if scenario.get("template_exit"):
        print(scenario["template_stderr"], file=sys.stderr)
        sys.exit(scenario["template_exit"])
    assignments = dict(args[i + 1].split("=", 1) for i, arg in enumerate(args) if arg == "--set-string")
    image = (f"{assignments['global.image.registry']}/obsr-{assignments['dispatcher.image.name']}:"
             f"{assignments['dispatcher.image.tag']}@{assignments['dispatcher.image.digest']}")
    config = {
        "kind": "ConfigMap",
        "metadata": {"name": "obsr-dispatcher-config", "annotations": {}},
        "data": {"dispatcher.yaml": "candidate configuration"},
    }
    if not scenario.get("absent_policy"):
        config["metadata"]["annotations"]["obsr.io/pesign-allowed-packages"] = json.dumps(
            scenario.get("pesign_policy", [])
        )
    deployment = {
        "kind": "Deployment",
        "metadata": {"name": "obsr-dispatcher"},
        "spec": {"template": {"spec": {"containers": [{
            "name": "dispatcher", "image": scenario.get("dispatcher_image", image),
            **scenario.get("dispatcher_container", {}),
        }]}}},
    }
    print(json.dumps([config, deployment, *scenario.get("extra_resources", [])]))
elif kind == "helm" and args[:3] == ["get", "manifest", "obsr"]:
    print("installed")
elif kind == "helm" and args[:2] == ["uninstall", "obsr"]:
    pass
elif kind == "kubectl" and args[:2] == ["-n", "obsr-staging"]:
    args = args[2:]
    lock = log_path.with_suffix(".lock")
    lock_name = "obsr-staging-deploy-lock"
    if args[:2] == ["get", "jobs"]:
        count = sum(json.loads(line)[3:5] == ["get", "jobs"]
                    for line in log_path.read_text().splitlines())
        print(json.dumps({"items": scenario.get("jobs_after_suspend",
                                                scenario.get("jobs", []))
                          if count > 1 else scenario.get("jobs", [])}))
        sys.exit(scenario.get("list_exit", 0))
    elif args[:3] == ["create", "configmap", lock_name]:
        if scenario.get("lock_owner") or scenario.get("lock_create_exit"):
            sys.exit(scenario.get("lock_create_exit", 1))
        owner, = (arg.split("=", 2)[2] for arg in args if arg.startswith("--from-literal=owner="))
        lock.write_text(owner)
    elif args[:3] == ["get", "configmap", lock_name]:
        print(lock.read_text() if lock.exists() else scenario.get("lock_owner", ""), end="")
    elif args[:3] == ["delete", "configmap", lock_name]:
        lock.unlink()
    elif args[:3] == ["get", "cronjob", "obsr-staging-deployer"]:
        print(json.dumps({"spec": {"suspend": scenario.get("suspend", False)}}))
    elif args[:3] == ["patch", "cronjob", "obsr-staging-deployer"]:
        if scenario.get("restore_exit") and sum(
            json.loads(line)[3:6] == args[:3] for line in log_path.read_text().splitlines()
        ) > 1:
            sys.exit(scenario["restore_exit"])
    elif args == ["version", "-o", "json"]:
        print(json.dumps({"serverVersion": {"gitVersion": "v1.33.0"}}))
    elif args[:2] == ["create", "--dry-run=client"]:
        source = "staging"
        if args[args.index("-f") + 1] == "-":
            source = sys.stdin.read().strip()
            if scenario.get("converter_exit"):
                print(scenario["converter_stderr"], file=sys.stderr)
                sys.exit(scenario["converter_exit"])
        candidate = json.loads(source) if source.startswith("[") else []
        if candidate:
            source = "selected"
        resource = scenario.get("protected_resources", {}).get(source) or {
            "kind": "Deployment",
            "metadata": {"name": "test-workload", "namespace": "obsr-staging"},
            "spec": {"template": {"spec": {"volumes": [
                {"name": "config", "secret": {"secretName": "test-secret",
                                                "items": [{"key": "password"}]}},
            ]}}},
        }
        print(json.dumps({"kind": "List", "items": [resource, *candidate]}))
    elif args[:2] == ["get", "secret"]:
        if scenario.get("missing_secret") == args[2]:
            sys.exit(1)
        print(json.dumps({"data": {"password": "dGVzdA==", "client-secret": "dGVzdA=="}}))
    elif args[:2] == ["get", "job"]:
        if args[2] == os.environ["DEPLOY_JOB_NAME"]:
            result = {"metadata": {
                "ownerReferences": [{"kind": "CronJob", "name": "obsr-staging-clean-deploy"}],
                "annotations": {
                    **({"cronjob.kubernetes.io/instantiate": "manual"} if scenario.get("manual", True) else {}),
                    **({"obsr.io/pesign-init": scenario["pesign_init"]} if "pesign_init" in scenario else {}),
                },
            }}
        else:
            result = scenario.get("hook_jobs", {}).get(args[2])
        if result is not None:
            print(json.dumps(result))
    elif args[0] == "delete":
        if any("data-obsr-" in arg for arg in args):
            sys.exit(scenario.get("pvc_exit", 0))
    elif args[0] == "apply":
        pass
    elif args[:2] == ["rollout", "status"]:
        if scenario.get("terminate_at") == args[2]:
            os.kill(os.getppid(), signal.SIGTERM)
        if scenario.get("not_ready") == args[2]:
            sys.exit(25)
    else:
        sys.exit(f"unexpected kubectl command: {args}")
elif kind == "seed" and args in ([], ["--init-pesign", "--exclusive-write-window"]):
    if args:
        subprocess.run(["bash", "deploy/staging/seed/pesign-preflight.sh"], check=True)
    sys.exit(scenario["seed_exit"])
elif kind == "pesign-preflight":
    if args == ["--check-permissions"]:
        sys.exit(scenario.get("pesign_permissions_exit", 0))
    verify = args[:1] == ["--verify"]
    if verify:
        args = args[1:]
    if args:
        deployment, config = (json.loads(Path(path).read_text()) for path in args)
        container, = deployment["spec"]["template"]["spec"]["containers"]
        checkout = event[-1]
        digest = next(line.split()[1] for line in scenario["images"][f"sha-{checkout}"]
                      if line.startswith("backend "))
        assert container["image"] == f"ghcr.io/kailiu42/obsr-backend:sha-{checkout}@{digest}"
        assert config["data"]["dispatcher.yaml"] == "candidate configuration"
    prefix = "verify" if verify else "pesign"
    print(scenario.get(f"{prefix}_report", json.dumps({"status": scenario.get(f"{prefix}_status", "ready")})))
    sys.exit(scenario.get(f"{prefix}_exit", 0))
else:
    sys.exit(f"unexpected command: {kind} {args}")
"""


class DeployerContract(unittest.TestCase):
    @classmethod
    def git(cls, repo, *args):
        return subprocess.check_output(["git", "-C", repo, *args], text=True, env=cls.env).strip()

    @classmethod
    def commit(cls, repo, message):
        cls.git(repo, "add", "-A")
        cls.git(repo, "commit", "--quiet", "--allow-empty", "-m", message)
        return cls.git(repo, "rev-parse", "HEAD")

    @classmethod
    def configure_repo(cls, repo):
        cls.git(repo, "config", "user.name", "Deployer Contract")
        cls.git(repo, "config", "user.email", "deployer@example.invalid")
        cls.git(repo, "config", "uploadpack.allowFilter", "true")

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="deployer-contract-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.repo = cls.root / "repo"
        cls.repo.mkdir()
        cls.bin = cls.root / "bin"
        cls.bin.mkdir()
        for name in ("helm", "kubectl", "registry", "seed", "pesign-preflight"):
            command = cls.bin / name
            command.write_text(STUB, encoding="utf-8")
            command.chmod(0o755)
        cls.env = {
            **{key: value for key, value in os.environ.items()
               if key not in (*PROXY_KEYS, "ALL_PROXY", "all_proxy")},
            "PATH": f"{cls.bin}:{os.environ['PATH']}",
            "HOME": str(cls.root),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{cls.repo.as_uri()}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/kailiu42/obsr.git",
        }

        cls.git(cls.repo, "init", "--quiet", "--initial-branch=main")
        cls.configure_repo(cls.repo)
        (cls.repo / CHECKER).parent.mkdir(parents=True)
        write_checker(cls.repo, "classic", TARGETS)
        cls.outside_window = cls.commit(cls.repo, "outside the 20-commit window")
        for i in range(18):
            cls.before_feature = cls.commit(cls.repo, f"before feature {i}")
        marker = cls.repo / MARKER
        marker.parent.mkdir(parents=True)
        marker.touch()
        write_contract(cls.repo)
        cls.feature = cls.commit(cls.repo, "introduce staging deployer contract")
        cls.git(cls.repo, "checkout", "--quiet", "-b", "topic")
        leap = cls.repo / SEED.with_name("leap.xml")
        leap.parent.mkdir()
        leap.write_text("fixture\n", encoding="utf-8")
        cls.side_commit = cls.commit(cls.repo, "topic change")
        cls.git(cls.repo, "checkout", "--quiet", "main")
        seed = cls.repo / SEED
        seed.parent.mkdir()
        seed.write_text('exec seed "$@"\n', encoding="utf-8")
        (cls.repo / PESIGN_PREFLIGHT).write_text('exec pesign-preflight "$@"\n', encoding="utf-8")
        chart = cls.repo / "deploy/helm/obsr"
        chart.mkdir(parents=True)
        for path in (chart / "Chart.yaml", chart / "values-staging.yaml",
                     *(marker.parent / name for name in ("postgresql.yaml", "valkey.yaml", "keycloak.yaml")),
                     *(seed.parent / name for name in SEED_ASSETS if name != leap.name)):
            path.write_text("fixture\n", encoding="utf-8")
        cls.previous = cls.commit(cls.repo, "first-parent change")
        cls.git(cls.repo, "merge", "--quiet", "--no-ff", "--no-edit", "topic")
        cls.head = cls.git(cls.repo, "rev-parse", "HEAD")

    @contextmanager
    def fixture_repo(self):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            self.git(scratch, "clone", "--quiet", "--branch", "main", self.repo, ".")
            repo = Path(scratch)
            self.configure_repo(repo)
            yield repo

    def deploy(self, *, clean=False, images=None, current=None, status=None,
               upgrade_exit=0, seed_exit=0, seed_secret=True, proxy_env=None,
               seed_data=None, repo=None, raw_reports=None, **scenario):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            scratch_path = Path(scratch)
            log = scratch_path / "calls.jsonl"
            secret = scratch_path / "seed-secret"
            if seed_secret:
                secret.write_text("fixture\n", encoding="utf-8")
            source_script = self.clean_script if clean else self.script
            entry = scratch_path / source_script.name
            entry.write_text(source_script.read_text(encoding="utf-8"), encoding="utf-8")
            site = scratch_path / "site"
            site.write_text("fixture site values\n", encoding="utf-8")
            common = source_script.with_name("common.sh").read_text(encoding="utf-8")
            (scratch_path / "common.sh").write_text(common.replace(
                "site_values=/etc/obsr-site/values.yaml", f"site_values={site}",
            ), encoding="utf-8")
            result = subprocess.run(
                ["bash", entry],
                cwd=scratch,
                env={
                    **self.env,
                    **({"GIT_CONFIG_KEY_0": f"url.{repo.as_uri()}.insteadOf"} if repo else {}),
                    **(proxy_env or {}),
                    "TMPDIR": scratch,
                    "DEPLOY_JOB_NAME": JOB,
                    "DEPLOY_POD_UID": "test-pod-uid",
                    "OBSR_SEED_SECRET_FILE": str(secret),
                    **({"OBSR_SEED_DATA_DIR": str(seed_data)} if seed_data is not None else {}),
                    "DEPLOYER_TEST_LOG": str(log),
                    "DEPLOYER_TEST_SCENARIO": json.dumps({
                        "status": status if status is not None else ("deployed" if current else None),
                        "current_tag": f"sha-{current}" if current else None,
                        "raw_reports": {f"sha-{commit}": report for commit, report in (raw_reports or {}).items()},
                        "images": {
                            f"sha-{commit}": (
                                [f"{target} {digest}" for target, digest in targets.items()]
                                if isinstance(targets, dict) else
                                [f"{target} {TARGETS[target]}" for target in targets]
                                if targets != "error" else targets
                            )
                            for commit, targets in (images or {}).items()
                        },
                        "upgrade_exit": upgrade_exit,
                        "seed_exit": seed_exit,
                        "proxy_keys": PROXY_KEYS,
                        **scenario,
                    }),
                },
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.calls = [json.loads(line) for line in log.read_text().splitlines()]
        self.result = result

    def assert_checked(self, *commits, expanded=None):
        self.assertEqual([call for call in self.calls if call[0] == "registry"], [
            ["registry", "kailiu42", f"sha-{commit}", "--report-missing",
             "expanded" if commit == expanded else "classic", commit]
            for commit in commits
        ])

    def assert_deployed(self, commit, *, clean=False, roles=ROLES, targets=TARGETS):
        self.assertEqual(self.result.returncode, 0, self.result.stdout + self.result.stderr)
        self.assert_helm_upgrade(commit, roles=roles, targets=targets)
        if not clean:
            self.assert_no_cleanup()
            self.assertFalse(any(call[0] == "seed" for call in self.calls))

    def assert_helm_upgrade(self, commit, *, roles=ROLES, targets=TARGETS):
        upgrades = [call[2:] for call in self.calls if call[:2] == ["helm", "upgrade"]]
        self.assertEqual(len(upgrades), 1)
        *args, checkout = upgrades[0]
        self.assertEqual(checkout, commit)
        self.assertEqual(args[:5], [
            "--install", "obsr", "deploy/helm/obsr", "--namespace", "obsr-staging",
        ])
        values = [args[i + 1] for i, arg in enumerate(args) if arg == "-f"]
        self.assertEqual(values[0], "deploy/helm/obsr/values-staging.yaml")
        self.assertEqual(len(values), 2)
        self.assertEqual(Path(values[1]).name, "site-values.yaml")
        template, = (call[2:] for call in self.calls if call[:2] == ["helm", "template"])
        self.assertEqual(template[-1], commit)
        self.assertEqual(template[:2], ["obsr", "deploy/helm/obsr"])
        self.assertEqual(template[2:-3], args[3:-4])
        self.assertIn("--reset-values", args)
        self.assertEqual(args[-3:], ["--wait", "--timeout", "10m"])
        self.assertNotIn("--rollback-on-failure", args)
        pins = [args[i + 1] for i, arg in enumerate(args) if arg == "--set-string"]
        expected = ["global.image.registry=ghcr.io/kailiu42"]
        for role, target in roles.items():
            expected.append(f"{role}.image.name={target}")
            if role != "planner":
                expected.append(f"{role}.image.tag=sha-{commit}")
            expected.append(f"{role}.image.digest={targets[target]}")
        self.assertEqual(pins, expected)

    def assert_no_cleanup(self):
        self.assertFalse(any(call[:2] == ["helm", "uninstall"] for call in self.calls))
        self.assertFalse(any(call[:4] == ["kubectl", "-n", "obsr-staging", "delete"] and
                             call[4:6] != ["configmap", LOCK] for call in self.calls))

    def kube_calls(self, *prefix):
        return [call[3:] for call in self.calls if call[:3] == ["kubectl", "-n", "obsr-staging"]
                and call[3:3 + len(prefix)] == list(prefix)]

    def assert_restored_and_unlocked(self, original=False):
        patches = self.kube_calls("patch", "cronjob", NIGHTLY)
        self.assertEqual([json.loads(call[call.index("-p") + 1]) for call in patches],
                         [{"spec": {"suspend": True}}, {"spec": {"suspend": original}}])
        self.assertEqual(self.calls[-1][3:6], ["delete", "configmap", LOCK])

    def assert_rejected(self, diagnostic):
        self.assertNotEqual(self.result.returncode, 0, self.result.stdout)
        self.assertIn(diagnostic, self.result.stderr)
        self.assertFalse(any(call[:2] == ["helm", "upgrade"] for call in self.calls))

    def assert_pesign_probes(self, commit, *projects):
        relevant = [call for call in self.calls if call[0] == "pesign-preflight"
                    or call[:2] == ["helm", "upgrade"]]
        self.assertEqual([call[0] for call in relevant], ["pesign-preflight"] * len(projects) + ["helm"])
        paths = relevant[0][-3:-1]
        for probe, project in zip(relevant[:-1], projects):
            flags = ["--verify"] if project == VERIFY_PROJECT else []
            self.assertEqual(probe[1:], [*flags, *paths, commit])

    def test_image_targets_match_release_sources(self):
        self.assertEqual(len(RELEASE_TARGETS), len(set(RELEASE_TARGETS)), str(IMAGE_CHECK))
        lists = {
            "deployer contract": json.loads((REPO_ROOT / CONTRACT).read_text(encoding="utf-8"))["targets"],
            "publish tags": read_target_list(IMAGE_WORKFLOW, r"^\s*targets=\(([^)\n]+)\)$").split(),
            "image matrix": [
                target.strip() for target in read_target_list(
                    IMAGE_WORKFLOW, r"^\s*target: &image-targets \[([^\]\n]+)\]$",
                ).split(",")
            ],
        }
        for source, targets in lists.items():
            with self.subTest(source=source):
                self.assertEqual(targets, RELEASE_TARGETS)

    def test_first_install_at_ready_head(self):
        self.deploy(images={self.head: TARGETS})
        self.assert_deployed(self.head)
        self.assert_checked(self.head)
        self.assertFalse(any(call[0] == "pesign-preflight" for call in self.calls))

    def test_both_deployer_template_argv_render_with_real_helm(self):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            site = Path(scratch) / "site-values.yaml"
            site.write_text("{}\n", encoding="utf-8")
            for clean in (False, True):
                with self.subTest(clean=clean):
                    self.deploy(clean=clean, images={self.head: TARGETS}, current=self.previous)
                    self.assert_deployed(self.head, clean=clean)
                    argv, = (call[1:-1] for call in self.calls if call[:2] == ["helm", "template"])
                    _, site_index = (i + 1 for i, arg in enumerate(argv) if arg == "-f")
                    # The actual site snapshot lived in the deployer's temporary checkout.
                    argv[site_index] = site
                    command = [self.real_helm, *argv]
                    rendered = subprocess.run(
                        command, cwd=REPO_ROOT, stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE, text=True, timeout=10,
                    )
                    self.assertEqual(rendered.returncode, 0, rendered.stderr)

                    rejected = subprocess.run(
                        [*command, "--set-string", f"planner.image.tag=sha-{self.head}"],
                        cwd=REPO_ROOT, stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE, text=True, timeout=10,
                    )
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertIn("values don't meet the specifications of the schema", rejected.stderr)
                    self.assertIn("/planner/image", rejected.stderr)

    def test_both_deployers_report_render_failures_without_leaking_stderr(self):
        sensitive = ("PRIVATE_SITE_PASSWORD=fixture-secret", "PRIVATE_SITE_TOKEN=fixture-token")
        secret_lines = "\n".join(sensitive)
        render_error = r"Could not render the selected Helm chart and site values \(Helm exit"
        cases = (
            ("planner-schema", {
                "template_exit": 29,
                "template_stderr": (
                    "Error: values don't meet the specifications of the schema(s) in the following chart(s):\n"
                    "obsr:\n- at '/planner/image': 'not' failed\n" + secret_lines
                ),
            }, rf"{render_error} 29\)[^\n]*/planner/image[^\n]*'not' failed[^\n]*tag is forbidden"),
            ("unknown-helm", {
                "template_exit": 31,
                "template_stderr": "Unexpected render failure\n" + secret_lines,
            }, rf"(?m){render_error} 31\)\.?$"),
            ("conversion-only", {
                "converter_exit": 37,
                "converter_stderr": "Could not read manifest\n" + secret_lines,
            }, r"Could not convert the selected Helm manifest to JSON \(exit 37\)"),
        )
        for clean, suspend in ((False, False), (True, False), (True, True)):
            for failure, overrides, diagnostic in cases:
                with self.subTest(clean=clean, suspend=suspend, failure=failure):
                    self.deploy(clean=clean, images={self.head: TARGETS}, current=self.previous,
                                suspend=suspend, **overrides)
                    self.assertNotEqual(self.result.returncode, 0, self.result.stdout)
                    self.assertRegex(self.result.stderr, diagnostic)
                    for line in sensitive:
                        self.assertNotIn(line, self.result.stdout)
                        self.assertNotIn(line, self.result.stderr)
                    self.assertFalse(any(call[:2] == ["helm", "upgrade"] for call in self.calls))
                    self.assert_no_cleanup()
                    self.assertFalse(self.kube_calls("apply"))
                    self.assertFalse(any(call[0] == "seed" for call in self.calls))
                    self.assertEqual(len(self.kube_calls("delete", "configmap", LOCK)), 1)
                    if clean:
                        self.assert_restored_and_unlocked(original=suspend)
                    else:
                        self.assertFalse(self.kube_calls("patch", "cronjob", NIGHTLY))

    def test_enabled_nightly_probes_candidate_before_upgrade(self):
        for policy in ([PESIGN_TARGET], FULL_PESIGN_POLICY, FULL_PESIGN_POLICY[::-1]):
            with self.subTest(policy=policy):
                self.deploy(images={self.head: TARGETS}, current=self.previous, seed_secret=False,
                            pesign_policy=policy)
                self.assert_deployed(self.head)
                contract_policy = LEGACY_POLICY if policy == [PESIGN_TARGET] else FULL_POLICY
                self.assert_pesign_probes(self.head, *contract_policy["probeProjects"])

    def test_nightly_rejects_unready_candidate_before_upgrade(self):
        for overrides, diagnostic in (
            ({"pesign_status": "missing-own-key"}, f"matching certificate for {PESIGN_TARGET['project']};"),
            ({"pesign_status": "missing-certificate"}, "active project-owned key"),
            ({"pesign_exit": 1}, "failed the read-only Staging pesign preflight"),
            ({"verify_status": "missing-own-key"}, f"matching certificate for {VERIFY_PROJECT};"),
            ({"verify_status": "missing-certificate"}, f"matching certificate for {VERIFY_PROJECT};"),
            ({"verify_exit": 1}, f"failed the read-only Staging pesign preflight for {VERIFY_PROJECT}."),
            ({"verify_report": '{"status":"ready"} {"status":"ready"}'}, f"matching certificate for {VERIFY_PROJECT};"),
            ({"dispatcher_image": "wrong:sha"}, "does not match the selected backend digest"),
        ):
            with self.subTest(overrides=overrides):
                self.deploy(images={self.head: TARGETS}, current=self.previous,
                            pesign_policy=FULL_PESIGN_POLICY, **overrides)
                self.assert_rejected(diagnostic)

    def test_both_deployers_reject_unsafe_merged_pesign_policy(self):
        for clean in (False, True):
            for overrides, diagnostic in (
                ({"absent_policy": True}, UNAPPROVED_PESIGN),
                ({"pesign_policy": [PESIGN_TARGET, PESIGN_TARGET]}, UNAPPROVED_PESIGN),
                ({"pesign_policy": [PESIGN_TARGET | {"package": "kernel:other"}]}, UNAPPROVED_PESIGN),
                ({"pesign_policy": FULL_PESIGN_POLICY[:-1]}, UNAPPROVED_PESIGN),
                ({"pesign_policy": FULL_PESIGN_POLICY[:-1] + [FULL_PESIGN_POLICY[2]]}, UNAPPROVED_PESIGN),
                ({"pesign_policy": FULL_PESIGN_POLICY[:-1] +
                  [FULL_PESIGN_POLICY[-1] | {"project": PESIGN_TARGET["project"]}]}, UNAPPROVED_PESIGN),
                ({"pesign_policy": FULL_PESIGN_POLICY[:-1] +
                  [{"project": VERIFY_PROJECT, "package": "kernel-source:*"}]}, UNAPPROVED_PESIGN),
                ({"pesign_policy": FULL_PESIGN_POLICY +
                  [{"project": VERIFY_PROJECT, "package": "kernel-source:kernel-obs-build"}]}, UNAPPROVED_PESIGN),
                ({"dispatcher_container": {"env": [{"name": "OBSR__Dispatcher__PESIGN"}]}},
                 "must not be overridden by the environment"),
                ({"extra_resources": [{"kind": "ClusterRole", "apiVersion": "rbac.authorization.k8s.io/v1"}]},
                 "externally managed RBAC"),
            ):
                with self.subTest(clean=clean, overrides=overrides):
                    self.deploy(clean=clean, images={self.head: TARGETS}, **overrides)
                    self.assert_rejected(diagnostic)
                    self.assert_no_cleanup()

    def test_initial_and_clean_installs_reject_enabled_policy(self):
        for policy in ([PESIGN_TARGET], FULL_PESIGN_POLICY):
            for clean, diagnostic in ((False, "First install"), (True, "Clean deploy")):
                with self.subTest(clean=clean, policy=policy):
                    self.deploy(clean=clean, images={self.head: TARGETS}, pesign_policy=policy,
                                pesign_init="exclusive-write-window")
                    self.assert_rejected(f"{diagnostic} requires pesign.allowedPackages: []")
                    self.assertFalse(any(call[0] == "pesign-preflight" for call in self.calls))
                    self.assert_no_cleanup()
                    if clean:
                        self.assert_restored_and_unlocked()

    def test_clean_activation_requires_disabled_site_and_explicit_init_authorization(self):
        self.deploy(clean=True, images={self.head: TARGETS}, pesign_init="yes")
        self.assert_rejected("Invalid obsr.io/pesign-init annotation")
        self.assert_no_cleanup()

        self.deploy(clean=True, images={self.head: TARGETS}, pesign_init="exclusive-write-window",
                    pesign_permissions_exit=9)
        self.assert_rejected("preflight permissions are unavailable")
        self.assert_no_cleanup()
        self.assert_restored_and_unlocked()

        self.deploy(clean=True, images={self.head: TARGETS}, pesign_init="exclusive-write-window")
        self.assert_deployed(self.head, clean=True)
        relevant = [call for call in self.calls if call[0] in ("seed", "pesign-preflight")
                    or call[:2] == ["helm", "upgrade"]]
        self.assertEqual([call[0] for call in relevant], ["pesign-preflight", "helm", "seed", "pesign-preflight"])
        self.assertEqual(relevant[0][1:-1], ["--check-permissions"])
        self.assertEqual(relevant[2][1:-1], ["--init-pesign", "--exclusive-write-window"])
        self.assertEqual(relevant[3][1:-1], [])

    def test_both_jobs_pass_optional_proxy_settings_to_their_clients(self):
        upper = {"HTTP_PROXY": "http://proxy.example.test:3128",
                 "HTTPS_PROXY": "http://proxy.example.test:3128", "NO_PROXY": ".svc"}
        normalized = upper | {key.lower(): value for key, value in upper.items()}
        explicit = normalized | {"http_proxy": "", "https_proxy": "http://other.example.test:3128",
                                 "no_proxy": ".svc.cluster.local"}
        for clean in (False, True):
            for supplied, expected in (({}, {}), (upper, normalized), (explicit, explicit)):
                with self.subTest(clean=clean, proxy_env=supplied):
                    self.deploy(clean=clean, images={self.head: TARGETS},
                                proxy_env=supplied, expected_proxy_env=expected)
                    self.assert_deployed(self.head, clean=clean)
                    self.assert_checked(self.head)
                    if clean:
                        self.assertIn(["seed", self.head], self.calls)

    def test_head_not_published_uses_latest_ready_first_parent(self):
        self.deploy(images={self.side_commit: TARGETS, self.previous: TARGETS}, current=self.feature)
        self.assert_deployed(self.previous)
        self.assert_checked(self.head, self.previous)

    def test_nightly_upgrades_to_ready_head_with_mcp(self):
        self.deploy(images={self.head: TARGETS}, current=self.previous)
        self.assert_deployed(self.head)
        self.assert_checked(self.head)

    def test_head_missing_one_image_is_incomplete(self):
        incomplete = set(TARGETS) - {"mcp"}
        self.deploy(images={self.head: incomplete, self.previous: TARGETS}, current=self.feature)
        self.assert_deployed(self.previous)
        self.assert_checked(self.head, self.previous)

    def test_bootstrap_uses_each_candidate_contract_checker_and_chart(self):
        with self.fixture_repo() as repo:
            chart = repo / "deploy/helm/obsr/Chart.yaml"
            write_contract(repo, policies=(LEGACY_POLICY,))
            chart.write_text("legacy chart\n", encoding="utf-8")
            older = self.commit(repo, "approve Leap kernel only")
            roles = ROLES | {"publisher": "publisher-v2"}
            write_contract(repo, targets=EXPANDED_TARGETS, roles=roles)
            write_checker(repo, "expanded", EXPANDED_TARGETS)
            chart.write_text("expanded chart\n", encoding="utf-8")
            head = self.commit(repo, "add publisher image and seven-package pesign policy")

            self.deploy(repo=repo, current=older, images={head: EXPANDED_TARGETS},
                        chart_fixture="expanded chart\n", pesign_policy=FULL_PESIGN_POLICY)
            self.assert_deployed(head, roles=roles, targets=EXPANDED_TARGETS)
            self.assert_checked(head, expanded=head)
            self.assert_pesign_probes(head, *FULL_POLICY["probeProjects"])

            # The original targets all exist at HEAD; only the new target is missing there.
            images = {head: TARGETS, older: TARGETS}
            self.deploy(repo=repo, current=older, images=images,
                        chart_fixture="legacy chart\n", pesign_policy=[PESIGN_TARGET])
            self.assert_deployed(older)
            self.assert_checked(head, older, expanded=head)
            self.assert_pesign_probes(older, *LEGACY_POLICY["probeProjects"])

            # Falling back must not retain the newer revision's broader policy.
            self.deploy(repo=repo, current=older, images=images,
                        chart_fixture="legacy chart\n", pesign_policy=FULL_PESIGN_POLICY)
            self.assert_rejected(UNAPPROVED_PESIGN)
            self.assert_checked(head, older, expanded=head)
            self.assertFalse(any(call[0] == "pesign-preflight" for call in self.calls))

    def test_missing_contract_skips_candidate_but_not_deployment_floor(self):
        with self.fixture_repo() as repo:
            (repo / CONTRACT).unlink()
            head = self.commit(repo, "omit contract")
            images = {head: TARGETS, self.head: TARGETS}
            self.deploy(repo=repo, images=images, current=self.previous)
            self.assert_deployed(self.head)
            self.assert_checked(self.head)

            self.deploy(repo=repo, images=images, current=head)
            self.assert_rejected(f"Current release sha-{head} has no Staging deployer contract; "
                                 "refusing to deploy an older commit.")
            self.assert_checked()
            self.assertFalse(any(call[:2] == ["helm", "template"] for call in self.calls))

    def test_invalid_contract_blocks_fallback(self):
        with self.fixture_repo() as repo:
            path = repo / CONTRACT
            valid = json.loads(path.read_text(encoding="utf-8"))
            no_api_tag = [role | {"mode": "digest-only"} if role["role"] == "api" else role
                          for role in valid["roles"]]
            wrong_dispatcher = [role | {"target": "publisher"} if role["role"] == "dispatcher" else role
                                for role in valid["roles"]]
            bad_contracts = {
                "malformed JSON": "{",
                "unsupported version": json.dumps(valid | {"version": 2}),
                "API without a tag": json.dumps(valid | {"roles": no_api_tag}),
                "dispatcher not bound to backend": json.dumps(valid | {"roles": wrong_dispatcher}),
            }
            # Each invalid revision gets a valid, ready first parent, so a silent skip would deploy it.
            for label, content in bad_contracts.items():
                with self.subTest(contract=label):
                    path.write_text(json.dumps(valid), encoding="utf-8")
                    older = self.commit(repo, "valid contract")
                    path.write_text(content, encoding="utf-8")
                    head = self.commit(repo, label)
                    self.deploy(repo=repo, images={head: TARGETS, older: TARGETS}, current=older)
                    self.assert_rejected(f"Invalid Staging deployer contract at sha-{head}.")
                    self.assert_checked()
                    self.assertFalse(any(call[:2] == ["helm", "template"] for call in self.calls))

    def test_incomplete_checker_output_blocks_fallback(self):
        partial = "\n".join([
            *(f"{target} {digest}" for target, digest in TARGETS.items() if target not in ("mcp", "planner")),
            "planner missing",
        ])
        for report, omitted in (("", RELEASE_TARGETS[0]), (partial, "mcp")):
            with self.subTest(omitted=omitted):
                self.deploy(images={self.previous: TARGETS}, raw_reports={self.head: report})
                self.assert_rejected(f"No image readiness result for {omitted} at sha-{self.head}.")
                self.assert_checked(self.head)
                self.assertFalse(any(call[:2] == ["helm", "template"] for call in self.calls))

    def test_unexpected_target_blocks_nightly_upgrade(self):
        self.deploy(images={self.head: TARGETS | {"bogus": f"sha256:{0:064x}"},
                            self.previous: TARGETS}, current=self.previous)
        self.assert_rejected(f"Unexpected image target bogus for sha-{self.head}.")
        self.assert_checked(self.head)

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
        with self.fixture_repo() as repo:
            newer = [self.commit(repo, f"newer candidate {i}") for i in range(19)]
            self.deploy(repo=repo, images={self.previous: TARGETS}, current=self.outside_window)
            self.assert_rejected(NO_ELIGIBLE)
            self.assert_checked(*reversed(newer), self.head)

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
        self.assert_rejected(NO_ELIGIBLE)
        self.assert_checked(self.head, self.previous, self.feature)

    def test_first_install_cannot_use_pre_feature_chart(self):
        self.deploy(images={self.before_feature: TARGETS})
        self.assert_rejected(NO_ELIGIBLE)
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
        self.assert_helm_upgrade(self.head)
        self.assertFalse(any(call[0] == "seed" for call in self.calls))
        self.assert_checked(self.head)

    def test_seed_failure_is_propagated_after_helm(self):
        self.deploy(clean=True, images={self.head: TARGETS}, seed_exit=37)
        self.assertEqual(self.result.returncode, 37, self.result.stderr)
        self.assert_helm_upgrade(self.head)
        self.assertEqual([call for call in self.calls if call[0] == "seed"], [["seed", self.head]])
        self.assert_restored_and_unlocked()

    def test_nightly_can_upgrade_without_seed_script(self):
        self.deploy(images={self.feature: TARGETS}, current=self.feature)
        self.assert_deployed(self.feature)

    def test_lock_contention_is_not_permission_error(self):
        for clean in (False, True):
            with self.subTest(clean=clean):
                self.deploy(clean=clean, images={self.head: TARGETS}, lock_owner="peer")
                self.assertEqual(self.result.returncode, 0, self.result.stderr)
                self.assertFalse(self.kube_calls("delete"))
                self.assertFalse(self.kube_calls("patch"))
                self.assert_checked()
                self.deploy(clean=clean, images={self.head: TARGETS}, lock_create_exit=1)
                self.assert_rejected("Could not acquire Staging deployment lock")
                self.assert_checked()

    def test_job_list_error_fails_closed(self):
        self.deploy(list_exit=1, images={self.head: TARGETS})
        self.assert_rejected("Could not check Staging deployment Jobs")
        self.assertFalse(self.kube_calls("create"))

    def test_pending_manual_or_old_nightly_job_blocks_deployment(self):
        jobs = [
            {"metadata": {"name": "custom-clean", "labels": {
                "app.kubernetes.io/name": NIGHTLY, "app.kubernetes.io/component": "clean-deploy",
            }}},
            {"metadata": {"name": "custom-old-nightly"}, "spec": {"template": {
                "metadata": {"labels": {"app.kubernetes.io/name": NIGHTLY}},
                "spec": {"serviceAccountName": NIGHTLY},
            }}},
            {"metadata": {"name": "old-scheduled-nightly", "ownerReferences": [
                {"kind": "CronJob", "name": NIGHTLY},
            ]}},
        ]
        for clean in (False, True):
            for job in jobs:
                with self.subTest(clean=clean, job=job["metadata"]["name"]):
                    self.deploy(clean=clean, images={self.head: TARGETS}, jobs=[job])
                    self.assertEqual(self.result.returncode, 0, self.result.stderr)
                    self.assertIn(job["metadata"]["name"], self.result.stdout)
                    self.assertFalse(self.kube_calls("create"))
                    self.assert_checked()

    def test_clean_rechecks_after_suspending_nightly(self):
        peer = {"metadata": {"name": "racing-nightly",
                             "ownerReferences": [{"kind": "CronJob", "name": NIGHTLY}]}}
        self.deploy(clean=True, jobs_after_suspend=[peer], images={self.head: TARGETS})
        self.assertEqual(self.result.returncode, 0, self.result.stderr)
        self.assert_checked()
        self.assert_no_cleanup()
        self.assert_restored_and_unlocked()

    def test_clean_refuses_a_scheduled_job(self):
        self.deploy(clean=True, manual=False, images={self.head: TARGETS})
        self.assert_rejected("Clean deploy requires a manual Job")
        self.assert_no_cleanup()
        self.assertFalse(self.kube_calls("create"))
        self.assertFalse(self.kube_calls("patch"))
        self.assert_checked()

    def test_clean_rebuild_order_and_exact_pvcs(self):
        labels = {"app.kubernetes.io/name": NIGHTLY, "app.kubernetes.io/component": "clean-deploy"}
        jobs = [
            {"metadata": {"name": JOB, "labels": labels}},
            {"metadata": {"name": "old-clean", "labels": labels},
             "status": {"conditions": [{"type": "Failed", "status": "True"}]}},
        ]
        hook = {"metadata": {"labels": {
            "app.kubernetes.io/instance": "obsr", "app.kubernetes.io/managed-by": "Helm",
            "app.kubernetes.io/component": "migrate",
        }, "annotations": {"helm.sh/hook": "pre-install,pre-upgrade"}}}
        self.deploy(clean=True, current=self.previous, images={self.head: TARGETS},
                    jobs=jobs, suspend=True, hook_jobs={"obsr-migrate": hook})
        self.assert_deployed(self.head, clean=True)
        actions = []
        for call in self.calls:
            if call[0] in ("registry", "seed"):
                actions.append(call[0])
            elif call[0] == "helm" and call[1] in ("template", "uninstall", "upgrade"):
                actions.append(call[1])
            elif call[0] == "kubectl" and call[3] in ("delete", "apply", "rollout"):
                if call[4:6] != ["configmap", LOCK]:
                    actions.append((call[3], call[5] if call[3] == "rollout" else call[4]))
        self.assertEqual(actions, [
            "registry", "template", "uninstall",
            ("delete", "deployment/keycloak-obsr-staging"), ("delete", "pvc"),
            ("apply", "-f"), ("rollout", "statefulset/obsr-postgresql"),
            ("rollout", "statefulset/obsr-valkey"), ("apply", "-f"),
            ("rollout", "deployment/keycloak-obsr-staging"), "upgrade", "seed",
        ])
        delete_workloads, = self.kube_calls("delete", "deployment/keycloak-obsr-staging")
        self.assertCountEqual([arg for arg in delete_workloads[1:] if not arg.startswith("--")],
                              ["deployment/keycloak-obsr-staging", "statefulset/obsr-postgresql",
                               "statefulset/obsr-valkey", "job/obsr-migrate"])
        delete_pvcs, = self.kube_calls("delete", "pvc")
        self.assertCountEqual([arg for arg in delete_pvcs[2:] if not arg.startswith("--")], PVC_NAMES)
        for command in (delete_workloads, delete_pvcs):
            self.assertIn("--cascade=foreground", command)
            self.assertIn("--wait=true", command)
            self.assertIn("--timeout=5m", command)
        uninstall, = (call for call in self.calls if call[:2] == ["helm", "uninstall"])
        self.assertIn("--keep-history", uninstall)
        self.assertEqual(uninstall[uninstall.index("--cascade") + 1], "foreground")
        self.assert_restored_and_unlocked(original=True)

    def test_clean_preflight_errors_leave_instance_intact(self):
        cases = [
            {"images": {}},
            {"images": {self.feature: TARGETS}},
            {"seed_secret": False},
            {"missing_secret": "test-secret"},
            {"status": "api-error"},
            {"current": self.previous, "protected_resources": {
                "installed": {"kind": "Secret", "metadata": {"name": "existing"}},
            }},
            {"protected_resources": {
                "staging": {"kind": "ConfigMap", "metadata": {"name": "obsr-staging-site"}},
            }},
            {"hook_jobs": {"obsr-migrate": {"metadata": {"name": "obsr-migrate"}}}},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                self.deploy(clean=True, **({"images": {self.head: TARGETS}} | overrides))
                self.assertNotEqual(self.result.returncode, 0, self.result.stdout)
                self.assert_no_cleanup()
                self.assertFalse(self.kube_calls("apply"))
                self.assert_restored_and_unlocked()

    def test_clean_preflight_rejects_missing_leap_xml(self):
        self.deploy(clean=True, current=self.previous, images={self.previous: TARGETS})
        self.assert_rejected(
            f"Required file is missing, empty or unreadable: {SEED.with_name('leap.xml')}."
        )
        self.assert_no_cleanup()
        self.assertFalse(self.kube_calls("apply"))
        self.assert_restored_and_unlocked()

    def test_clean_rejects_proxy_configmap_before_any_destructive_operation(self):
        proxy = {"kind": "ConfigMap", "metadata": {"name": "obsr-staging-proxy"}}
        for source in ("selected", "staging", "installed"):
            with self.subTest(source=source):
                nested = {"kind": "List", "items": [{"kind": "List", "items": [proxy]}]}
                self.deploy(clean=True, current=self.previous, images={self.head: TARGETS},
                            protected_resources={source: nested})
                self.assert_rejected("preserves the staging Secrets and site/proxy ConfigMaps"
                                     if source == "installed" else "protected Secret or site/proxy ConfigMap")
                self.assert_no_cleanup()
                self.assertFalse(self.kube_calls("apply"))
                self.assert_restored_and_unlocked()

    def test_clean_preflight_rejects_missing_layer_assets_before_cleanup(self):
        for omitted in ("slfo.xml", "backports.xml", "slfo.prjconf", "backports.prjconf", "prjconf"):
            with self.subTest(omitted=omitted), tempfile.TemporaryDirectory(dir=self.root) as tmp:
                missing = Path(tmp) / omitted
                for name in SEED_ASSETS:
                    if name != omitted:
                        (missing.parent / name).write_text("fixture\n", encoding="utf-8")
                self.deploy(clean=True, current=self.previous, images={self.head: TARGETS},
                            seed_data=missing.parent)
                self.assert_rejected(f"Required file is missing, empty or unreadable: {missing}.")
                self.assert_no_cleanup()
                self.assertFalse(self.kube_calls("apply"))
                self.assert_restored_and_unlocked()

    def test_failed_rebuild_phase_prevents_seed_and_restores_schedule(self):
        cases = [
            ({"pvc_exit": 21}, 21),
            ({"not_ready": "statefulset/obsr-postgresql"}, 25),
            ({"not_ready": "deployment/keycloak-obsr-staging"}, 25),
            ({"upgrade_exit": 23}, 23),
            ({"terminate_at": "statefulset/obsr-postgresql"}, 143),
        ]
        for scenario, code in cases:
            with self.subTest(scenario=scenario):
                self.deploy(clean=True, images={self.head: TARGETS}, **scenario)
                self.assertEqual(self.result.returncode, code, self.result.stdout + self.result.stderr)
                self.assertFalse(any(call[0] == "seed" for call in self.calls))
                self.assert_restored_and_unlocked()

    def test_restore_failure_leaves_lock_for_manual_recovery(self):
        self.deploy(clean=True, images={}, restore_exit=31)
        self.assertNotEqual(self.result.returncode, 0)
        self.assertIn("retaining", self.result.stderr)
        self.assertFalse(self.kube_calls("delete", "configmap", LOCK))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(f"usage: {sys.argv[0]} EXTRACTED_DEPLOY_SH EXTRACTED_CLEAN_DEPLOY_SH ABSOLUTE_HELM")
    DeployerContract.real_helm = Path(sys.argv.pop())
    if (not DeployerContract.real_helm.is_absolute() or not DeployerContract.real_helm.is_file()
            or not os.access(DeployerContract.real_helm, os.X_OK)):
        sys.exit("ABSOLUTE_HELM must point to an executable Helm file")
    DeployerContract.clean_script = Path(sys.argv.pop()).resolve(strict=True)
    DeployerContract.script = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main(verbosity=2)
