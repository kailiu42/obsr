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
import sys
import tempfile

from build_observations import UnitLogs, install_progress, recipe_unit, task_unit
from plan import TASK, UNIT, _source, target_argument, unit_signature


_RUNQUEUE = "bb.runqueue."
_TASK_STARTED = "bb.build.TaskStarted"
_REAL_SUCCESS = {"runQueueTaskCompleted", "runQueueTaskSkipped"}
_EVENTS = _REAL_SUCCESS | {
    "runQueueTaskStarted",
    "runQueueTaskFailed",
    "sceneQueueTaskStarted",
    "sceneQueueTaskCompleted",
    "sceneQueueTaskFailed",
}
_LICENSE_TASKS = {"do_rootfs", "do_populate_lic_deploy"}
_runqueue_receipt = None


def _capture_runqueue(receipt, assigned, disabled):
    """Run inside the BitBake cooker; events only expose taskhash, not unihash."""
    from bb.runqueue import RunQueue, runQueueComplete, runQueueFailed

    global _runqueue_receipt
    if _runqueue_receipt is None:
        if assigned:
            install_progress(frozenset(assigned))
        if disabled:
            from adapters.check_policy import install

            install(frozenset(disabled))
        execute = RunQueue._execute_runqueue

        def record(queue):
            try:
                return execute(queue)
            finally:
                if queue.state in (runQueueComplete, runQueueFailed):
                    progress = getattr(queue.rqexe, "obsr_progress", None)
                    if progress is not None:
                        progress.close()
                    tasks = queue.rqdata.runtaskentries
                    _runqueue_receipt.write_text(json.dumps({
                        "deps": {tid: sorted(task.depends) for tid, task in tasks.items()},
                        "unihashes": {tid: task.unihash for tid, task in tasks.items()},
                        "check_tasks": getattr(queue, "obsr_check_tasks", ()),
                        "check_inapplicable": getattr(queue, "obsr_check_inapplicable", ()),
                    }), encoding="utf-8")

        RunQueue._execute_runqueue = record
    _runqueue_receipt = receipt


def _record_licenses(event, d, release, root):
    """Run in the task process with the expanded IMAGE_NAME and task overrides."""
    from bb.data import inherits_class

    task = event.taskname
    if task not in _LICENSE_TASKS or not inherits_class("license_image", d):
        return
    if task == "do_rootfs":
        command = ("ROOTFS_POSTUNINSTALL_COMMAND" if release == "scarthgap"
                   else "ROOTFS_POSTPROCESS_COMMAND")
        funcs = set((d.getVar(command) or "").replace(";", " ").split())
        names = []
        if "write_package_manifest" in funcs:
            names.append("package.manifest")
        if "license_create_manifest" in funcs:
            names.append("license.manifest")
    else:
        names = ["image_license.manifest"]
    if not names:
        return
    base = Path(d.getVar("LICENSE_DIRECTORY"))
    if release == "scarthgap":
        base /= d.getVar("SSTATE_PKGARCH")
    path = base / d.getVar("IMAGE_NAME")
    # The worker passes the runqueue recipe filename, including variant and MC.
    tid = f"{event._fn}:{task}"
    receipt = root / hashlib.sha256(tid.encode()).hexdigest()
    pending = receipt.with_suffix(".pending")
    pending.write_text(json.dumps([tid, [str(path / name) for name in names]]), encoding="utf-8")
    pending.replace(receipt)


def _instrument(s, root, queue, assigned):
    from sources import _temporary_class

    licenses = root / "licenses"
    licenses.mkdir()
    runner = str(Path(__file__).resolve().parent)
    config = _temporary_class(
        root, "obsr-build-receipts",
        'addhandler obsr_runqueue_receipt obsr_license_receipt obsr_full_git_mirrors\n'
        'obsr_runqueue_receipt[eventmask] = "bb.event.ConfigParsed"\n'
        'obsr_license_receipt[eventmask] = "bb.build.TaskStarted"\n'
        'obsr_full_git_mirrors[eventmask] = "bb.build.TaskStarted"\n'
        'python obsr_runqueue_receipt() {\n'
        '    import sys\n'
        '    from pathlib import Path\n'
        f'    sys.path.insert(0, {runner!r})\n'
        '    from build import _capture_runqueue\n'
        f'    _capture_runqueue(Path({str(queue)!r}), {assigned!r}, {s.check_disabled_units!r})\n'
        '}\n'
        'python obsr_license_receipt() {\n'
        '    import sys\n'
        '    from pathlib import Path\n'
        f'    sys.path.insert(0, {runner!r})\n'
        '    from build import _record_licenses\n'
        f'    _record_licenses(e, d, {s.release!r}, Path({str(licenses)!r}))\n'
        '}\n'
        'python obsr_full_git_mirrors() {\n'
        '    if e.taskname != "do_fetch":\n'
        '        return\n'
        '    import sys\n'
        '    from pathlib import Path\n'
        f'    sys.path.insert(0, {runner!r})\n'
        '    from sources import _prepare_full_git_mirrors\n'
        f'    _prepare_full_git_mirrors(d, Path({str(s.mirror)!r}), Path({str(s.top)!r}))\n'
        '}\n',
        "",
    )
    return config, licenses


class _EventData:
    pass


class _EventReader(pickle.Unpickler):
    """BitBake's JSON log embeds pickles. Decode only inert task data."""

    def find_class(self, module, name):
        if ((module == "bb.runqueue" and (name in _EVENTS or name == "RunQueueStats"))
                or (module == "bb.build" and name == "TaskStarted")):
            return _EventData
        raise pickle.UnpicklingError(f"unexpected event log class: {module}.{name}")


def _read_outcomes(log, parts=None, policy_tasks=(), dependency_receipts=None):
    completed, restored, failed = set(), set(), {}
    policy_skips = set()
    if not log.exists():
        return completed, failed
    with log.open(encoding="utf-8") as stream:
        for line in stream:
            record = json.loads(line)
            classname = record.get("class", "")
            if classname == _TASK_STARTED and parts is not None:
                try:
                    data = _EventReader(io.BytesIO(base64.b64decode(record["vars"]))).load()
                except (pickle.UnpicklingError, EOFError):
                    continue
                parts.task_output(data)
                continue
            if not classname.startswith(_RUNQUEUE):
                continue
            event = classname[len(_RUNQUEUE):]
            if event not in _EVENTS:
                continue
            payload = base64.b64decode(record["vars"])
            data = _EventReader(io.BytesIO(payload)).load()
            task = data.taskid
            if task in policy_tasks:
                if event == "runQueueTaskStarted":
                    policy_skips.discard(task)
                    if getattr(data, "noexec", False):
                        policy_skips.add(task)
                if dependency_receipts is not None and task in dependency_receipts:
                    if event == "runQueueTaskCompleted" and task in policy_skips:
                        dependency_receipts[task] = "skipped_by_policy"
                    elif event == "runQueueTaskSkipped" and getattr(data, "reason", None) == "covered":
                        dependency_receipts[task] = "covered by setscene"
                    elif event in ("runQueueTaskStarted", "runQueueTaskFailed"):
                        dependency_receipts[task] = None
            if parts is not None:
                parts.lifecycle(event, data, policy_skip=task in policy_skips)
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


def _identity_graph(s, handle, deps):
    """Map executed BitBake filenames to units without generating a second runqueue."""
    from bb.cache import virtualfn2realfn
    from bb.data import inherits_class
    from sources import verify_revisions

    by_recipe = defaultdict(list)
    for tid in deps:
        fn, task = tid.rsplit(":", 1)
        by_recipe[fn].append(task)
    tids, pns, owners = {}, {}, {}
    for fn, tasks in by_recipe.items():
        realfile, variant, mc = virtualfn2realfn(fn)
        _source(s, realfile)
        recipe = handle.parse_recipe_file(fn)
        s.validate(recipe, recipe=True)
        if "do_fetch" in tasks:
            verify_revisions(s, recipe)
        pn = recipe.getVar("PN")
        inherits = {name for name in ("native", "nativesdk") if inherits_class(name, recipe)}
        base = recipe_unit(pn, variant, inherits, recipe.getVar("BPN"), mc)
        for task in tasks:
            unit = task_unit(base, task)
            if not UNIT.fullmatch(unit) or not TASK.fullmatch(task):
                raise ValueError(f"BitBake unit or task cannot be represented: {unit}:{task}")
            if owners.setdefault(unit, fn) != fn:
                raise ValueError(f"multiple BitBake recipes map to OBS unit {unit}")
            pns[unit] = pn
            tids[f"{fn}:{task}"] = unit, task
    return {"tids": tids, "deps": deps}, pns


def _units(graph, unihashes, selected, completed, failed, returncode):
    hashes = defaultdict(dict)
    tasks = defaultdict(set)
    for tid, (unit, task) in graph["tids"].items():
        unihash = unihashes[tid]
        if not unihash:
            raise RuntimeError(f"no final BitBake unihash for task {tid}")
        hashes[unit][task] = unihash
        tasks[unit].add(tid)
    selected = set(hashes) if selected is None else set(selected)
    if not selected or selected - hashes.keys():
        raise ValueError(f"build units missing from BitBake graph: {sorted(selected - hashes.keys())}")
    if not returncode and (failed or graph["tids"].keys() - completed):
        raise RuntimeError("BitBake returned success without completing its runqueue")

    blockers = _blockers(graph["deps"], completed, failed)
    units = []
    for unit in sorted(selected):
        incomplete = tasks[unit] - completed
        own_failures = incomplete & failed.keys()
        if own_failures:
            task = min(own_failures)
            status = {
                "code": "failed",
                "actual_signature": unit_signature(hashes[unit]),
                "details": f"{graph['tids'][task][1]} failed (exit {failed[task]})",
            }
        elif not incomplete:
            status = {"code": "succeeded", "actual_signature": unit_signature(hashes[unit])}
        elif all(task in blockers for task in incomplete):
            dependency = min(graph["tids"][blockers[task]][0] for task in incomplete)
            status = {"code": "blocked", "dependency": dependency}
        else:
            status = {
                "code": "failed",
                "actual_signature": unit_signature(hashes[unit]),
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


def _declared_licenses(receipts, graph, deploy, owners):
    # These files are written directly instead of via a deployment sstate manifest.
    for receipt in receipts.iterdir():
        if receipt.suffix == ".pending":
            continue
        tid, paths = json.loads(receipt.read_text(encoding="utf-8"))
        unit, _ = graph["tids"][tid]
        for name in paths:
            path = Path(name)
            if not path.is_relative_to(deploy) or path.parent.resolve() != path.parent:
                raise RuntimeError(f"invalid license output path for {unit}: {path}")
            _claim(owners, path, unit)


def _owners(top, d, pns, graph, licenses):
    by_task = defaultdict(set)
    for unit, task in graph["tids"].values():
        by_task[pns[unit], task.removeprefix("do_")].add(unit)
    deploy = Path(d.getVar("DEPLOY_DIR"))
    manifests = Path(d.getVar("SSTATE_MANIFESTS"))
    rpm_lock = Path(d.getVar("DEPLOY_DIR_RPM")) / "rpm.lock"
    owners = {}
    if not deploy.exists():
        return deploy, rpm_lock, owners
    if not deploy.is_relative_to(top) or deploy.resolve() != deploy:
        raise RuntimeError(f"deployment root is not a workspace directory: {deploy}")
    _declared_licenses(licenses, graph, deploy, owners)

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


def _artifacts(s, d, pns, graph, succeeded, licenses):
    deploy, rpm_lock, owners = _owners(s.top, d, pns, graph, licenses)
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

    assigned = s.request.get("units")
    if assigned is not None and (not isinstance(assigned, list) or not assigned or
            any(not isinstance(unit, str) or not UNIT.fullmatch(unit) for unit in assigned) or
            len(set(assigned)) != len(assigned)):
        raise ValueError("build units must be distinct OBS unit names")
    preflight(s)
    targets = s.request["targets"]
    with tempfile.TemporaryDirectory(prefix="bitbake-receipts-", dir=s.top) as directory:
        root = Path(directory)
        log = root / "events.json"
        queue = root / "runqueue.json"
        config, licenses = _instrument(s, root, queue, assigned)
        result = s.run("-k", "--write-log", str(log), "--", *(target_argument(t) for t in targets),
                       extra_conf=(config,))
        if not queue.is_file():
            raise RuntimeError(f"BitBake exited with status {result.returncode} without a final runqueue")
        runtime = json.loads(queue.read_text(encoding="utf-8"))
        with s.tinfoil() as handle:
            graph, pns = _identity_graph(s, handle, runtime["deps"])
            reported = frozenset(assigned or ())
            parts = UnitLogs(s.top, s.tmp, graph["tids"], reported) if assigned else None
            if parts is not None:
                parts.check_inapplicable(runtime["check_inapplicable"])
            policy_tasks = frozenset(runtime["check_tasks"])
            # The worker imports per-unit logs only for assigned report roots.
            # Put excluded dependencies' decisions in the existing job log.
            dependencies = {tid: None for tid in policy_tasks
                            if graph["tids"][tid][0] not in reported}
            completed, failed = _read_outcomes(log, parts, policy_tasks, dependencies)
            for tid, status in sorted(dependencies.items()):
                if status is not None:
                    unit, task = graph["tids"][tid]
                    print(f"OBSR check policy: [{unit}:{task}] {status}", file=sys.stderr)
            for unit in runtime["check_inapplicable"]:
                if unit not in reported:
                    print(f"OBSR check policy: [{unit}] not_applicable", file=sys.stderr)
            units = _units(graph, runtime["unihashes"], assigned,
                           completed, failed, result.returncode)
            succeeded = {unit["unit"] for unit in units if unit["status"]["code"] == "succeeded"}
            artifacts = _artifacts(s, handle.config_data, pns, graph, succeeded, licenses)
    return {"schema_version": 1, "units": units, "artifacts": artifacts}
