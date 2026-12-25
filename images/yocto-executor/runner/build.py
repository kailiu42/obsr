# SPDX-License-Identifier: GPL-2.0-only
"""Run BitBake and collect its unit outcomes and deployment receipts."""

import base64
from collections import defaultdict, deque
import hashlib
import io
import json
import os
from pathlib import Path
import pickle
import stat
import tempfile

from plan import snapshot, target_argument


_RUNQUEUE = "bb.runqueue."
_REAL_SUCCESS = {"runQueueTaskCompleted", "runQueueTaskSkipped"}
_EVENTS = _REAL_SUCCESS | {
    "runQueueTaskStarted",
    "runQueueTaskFailed",
    "sceneQueueTaskStarted",
    "sceneQueueTaskCompleted",
    "sceneQueueTaskFailed",
}
_LICENSE_TASKS = {"do_rootfs", "do_populate_lic_deploy"}


class _EventData:
    pass


class _EventReader(pickle.Unpickler):
    """BitBake's JSON log embeds pickles. Decode only inert runqueue data."""

    def find_class(self, module, name):
        if module == "bb.runqueue" and (name in _EVENTS or name == "RunQueueStats"):
            return _EventData
        raise pickle.UnpicklingError(f"unexpected event log class: {module}.{name}")


def _read_outcomes(log):
    completed, restored, failed = set(), set(), {}
    if not log.exists():
        return completed, failed
    with log.open(encoding="utf-8") as stream:
        for line in stream:
            record = json.loads(line)
            classname = record.get("class", "")
            if not classname.startswith(_RUNQUEUE):
                continue
            event = classname[len(_RUNQUEUE):]
            if event not in _EVENTS:
                continue
            payload = base64.b64decode(record["vars"])
            data = _EventReader(io.BytesIO(payload)).load()
            task = data.taskid
            if event == "sceneQueueTaskCompleted":
                restored.add(task)
            elif event in _REAL_SUCCESS:
                completed.add(task)
                failed.pop(task, None)
            elif event == "runQueueTaskFailed":
                failed[task] = data.exitcode
                restored.discard(task)
                completed.discard(task)
            else:
                # A retry or real run can supersede an earlier setscene restore.
                restored.discard(task)
                if event == "runQueueTaskStarted":
                    completed.discard(task)
    return completed | (restored - failed.keys()), failed


def _blockers(deps, completed, failed):
    reverse = defaultdict(list)
    for task, requirements in deps.items():
        if task not in completed:
            for requirement in requirements:
                if requirement not in completed:
                    reverse[requirement].append(task)
    root = {task: task for task in failed}
    queue = deque(sorted(failed))
    while queue:
        task = queue.popleft()
        for dependent in reverse[task]:
            if dependent not in root:
                root[dependent] = root[task]
                queue.append(dependent)
    return root


def _units(plan, graph, selected, completed, failed, returncode):
    signatures = {unit["unit"]: unit["signature"] for unit in plan["units"]}
    tasks = defaultdict(list)
    for tid, (unit, _) in graph["tids"].items():
        tasks[unit].append(tid)
    selected = set(signatures) if selected is None else set(selected)
    if not selected or selected - signatures.keys():
        raise ValueError(f"build units missing from BitBake graph: {sorted(selected - signatures.keys())}")
    if not returncode and (failed or graph["tids"].keys() - completed):
        raise RuntimeError("BitBake returned success without completing its runqueue")

    blockers = _blockers(graph["deps"], completed, failed)
    units = []
    for unit in sorted(selected):
        signature = signatures[unit]
        incomplete = set(tasks[unit]) - completed
        own_failures = incomplete & failed.keys()
        if own_failures:
            task = min(own_failures)
            status = {
                "code": "failed",
                "actual_signature": signature,
                "details": f"{graph['tids'][task][1]} failed (exit {failed[task]})",
            }
        elif not incomplete:
            status = {"code": "succeeded", "actual_signature": signature}
        elif all(task in blockers for task in incomplete):
            dependency = min(graph["tids"][blockers[task]][0] for task in incomplete)
            status = {"code": "blocked", "dependency": dependency}
        else:
            status = {
                "code": "failed",
                "actual_signature": signature,
                "details": f"BitBake exited with status {returncode} before completing the unit",
            }
        units.append({"unit": unit, "status": status})
    return units


def _regular(path):
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def _manifest_index(directory):
    """Read OE-Core's index-${SSTATE_MANMACH} files, not guessed PN suffixes."""
    prefixes = {}
    for index in directory.glob("index-*"):
        if index.name.endswith(".lock") or not _regular(index):
            continue
        arch = index.name.removeprefix("index-")
        prefix = f"manifest-{arch}-"
        with index.open(encoding="utf-8") as stream:
            for line in stream:
                fields = line.split()
                if len(fields) == 1 and arch.startswith("machine-"):
                    continue  # OE-Core's separate stamp-only pruning index.
                _, name, _ = fields
                path = Path(name)
                if path.parent != directory or not path.name.startswith(prefix):
                    raise RuntimeError(f"invalid sstate index entry: {name}")
                pn = path.name.removeprefix(prefix)
                if prefixes.setdefault(path.name, pn) != pn:
                    raise RuntimeError(f"ambiguous sstate manifest prefix: {path.name}")
    return prefixes


def _entries(manifest):
    with manifest.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.endswith("/\n"):
                yield Path(line.removesuffix("\n"))


def _pkgdata_recipe(entries, pn):
    """Confirm packager provenance using OE's per-recipe and runtime pkgdata."""
    found = False
    for path in entries:
        if path.name != pn or not _regular(path):
            continue
        with path.open(encoding="utf-8") as stream:
            name, _, packages = stream.readline().partition(": ")
        if name != "PACKAGES":
            continue
        for package in packages.split():
            runtime = path.parent / "runtime" / package
            if runtime not in entries or not _regular(runtime):
                continue
            with runtime.open(encoding="utf-8") as stream:
                for line in stream:
                    key, _, value = line.rstrip("\n").partition(": ")
                    if key in {"PN", f"PN:{package}"}:
                        if value != pn:
                            raise RuntimeError(f"pkgdata for {package} names {value}, not {pn}")
                        found = True
                        break
    return found


def _claim(owners, path, unit):
    other = owners.setdefault(path, unit)
    if other != unit:
        raise RuntimeError(f"ambiguous deployment ownership for {path}: {other}, {unit}")


def _declared_licenses(handle, release, graph, deploy, owners):
    # license_image.bbclass writes these directly, outside the image sstate
    # manifest. The configured link identifies its possibly timestamped directory.
    recipes = {}
    for tid, (unit, task) in graph["tids"].items():
        if task not in _LICENSE_TASKS:
            continue
        fn = tid.rsplit(":", 1)[0]
        if fn not in recipes:
            recipes[fn] = handle.parse_recipe_file(fn)
        recipe = recipes[fn]
        directory = recipe.getVar("LICENSE_DIRECTORY")
        if not directory:
            continue
        base = Path(directory)
        if release == "scarthgap":
            base /= recipe.getVar("SSTATE_PKGARCH")
        link = recipe.getVar("IMAGE_LINK_NAME")
        alias = base / link if link else None
        image = recipe.getVar("IMAGE_NAME")
        if alias is not None and alias.is_symlink():
            path = alias.resolve()
        elif image:
            path = base / image
        else:
            continue
        if path.parent != base or not path.is_relative_to(deploy):
            raise RuntimeError(f"invalid license output path for {unit}: {path}")
        filename = "license.manifest" if task == "do_rootfs" else "image_license.manifest"
        _claim(owners, path / filename, unit)


def _owners(s, plan, graph):
    by_unit = {unit["unit"]: unit["pn"] for unit in plan["units"]}
    by_task = defaultdict(set)
    for unit, task in graph["tids"].values():
        by_task[by_unit[unit], task.removeprefix("do_")].add(unit)
    needs_recipes = any(task in _LICENSE_TASKS for _, task in graph["tids"].values())
    with s.tinfoil(config_only=not needs_recipes) as handle:
        d = handle.config_data
        deploy = Path(d.getVar("DEPLOY_DIR"))
        manifests = Path(d.getVar("SSTATE_MANIFESTS"))
        rpm_lock = Path(d.getVar("DEPLOY_DIR_RPM")) / "rpm.lock"
        owners = {}
        if not deploy.exists():
            return deploy, rpm_lock, owners
        if not deploy.is_relative_to(s.top) or deploy.resolve() != deploy:
            raise RuntimeError(f"deployment root is not a workspace directory: {deploy}")
        _declared_licenses(handle, s.release, graph, deploy, owners)

    prefixes = _manifest_index(manifests)
    package_writers, pkgdata = set(), {}
    for manifest in manifests.glob("manifest-*"):
        name, dot, task = manifest.name.rpartition(".")
        if not dot or name not in prefixes or not _regular(manifest):
            continue
        pn = prefixes[name]
        units = by_task.get((pn, task))
        if not units:
            continue
        if task == "packagedata":
            pkgdata.setdefault(pn, set()).update(_entries(manifest))
            continue
        for path in _entries(manifest):
            if not path.is_relative_to(deploy):
                continue
            if len(units) != 1:
                raise RuntimeError(f"ambiguous deployment task {pn}:do_{task} for {path}")
            _claim(owners, path, next(iter(units)))
            if task.startswith("package_write_") and _regular(path):
                package_writers.add(pn)
    for pn in sorted(package_writers):
        if not _pkgdata_recipe(pkgdata.get(pn, ()), pn):
            raise RuntimeError(f"missing pkgdata provenance for deployed packages from {pn}")
    return deploy, rpm_lock, owners


def _stage(source, destination):
    if destination.parent.resolve() != destination.parent:
        raise RuntimeError(f"artifact output directory must not contain symlinks: {destination.parent}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as content:
        if not stat.S_ISREG(os.fstat(content.fileno()).st_mode):
            raise RuntimeError(f"not a regular deployment file: {source}")
        with destination.open("xb") as staged:
            while chunk := content.read(1024 * 1024):
                staged.write(chunk)
                digest.update(chunk)
                size += len(chunk)
    return digest.hexdigest(), size


def _walk_error(error):
    raise error


def _artifacts(s, plan, graph, succeeded):
    deploy, rpm_lock, owners = _owners(s, plan, graph)
    if not deploy.exists():
        return []
    files = []
    for root, _, names in os.walk(deploy, onerror=_walk_error):
        for name in names:
            path = Path(root) / name
            if path == rpm_lock or not _regular(path):
                continue
            unit = owners.get(path)
            if unit is None:
                raise RuntimeError(f"deployment file has no owner: {path}")
            if unit in succeeded:
                relative = path.relative_to(deploy)
                wire_path = relative.as_posix()
                if wire_path.startswith("-") or any(
                    c == "\\" or ord(c) < 32 or 127 <= ord(c) < 160 for c in wire_path
                ):
                    raise RuntimeError(f"invalid artifact path: {relative}")
                if relative.suffix != ".wic":
                    files.append((relative, unit))
    artifacts = []
    if s.artifacts.is_symlink():
        raise RuntimeError("artifact root must not be a symlink")
    for relative, unit in sorted(files):
        digest, size = _stage(deploy / relative, s.artifacts / relative)
        artifacts.append({"unit": unit, "path": relative.as_posix(), "sha256": digest, "size": size})
    return artifacts


def run(s):
    """Report partial batch results, even when BitBake exits unsuccessfully."""
    from sources import preflight

    preflight(s)
    targets = s.request["targets"]
    with tempfile.TemporaryDirectory(prefix="bitbake-events-", dir=s.top) as directory:
        log = Path(directory) / "events.json"
        result = s.run("-k", "--write-log", str(log), "--", *(target_argument(t) for t in targets))
        completed, failed = _read_outcomes(log)
        # The build may have added hash equivalences. Reuse the planner's graph
        # and signature calculation once the updated mappings are visible.
        plan, graph = snapshot(s, targets=targets)
        units = _units(plan, graph, s.request.get("units"), completed, failed, result.returncode)
        succeeded = {unit["unit"] for unit in units if unit["status"]["code"] == "succeeded"}
        artifacts = _artifacts(s, plan, graph, succeeded)
    return {"schema_version": 1, "units": units, "artifacts": artifacts}
