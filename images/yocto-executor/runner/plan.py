# SPDX-License-Identifier: GPL-2.0-only
"""Report the actual BitBake task closure and its source inputs."""

from collections import defaultdict
from graphlib import CycleError, TopologicalSorter
import hashlib
import json
from pathlib import Path
import re

from adapters import (
    compare_sigfiles, dependency_tree, dump_sigdata, missing_sstate, plan_metadata,
    plan_configuration, prepare_plan, wait_for_plan_cache,
)


PREVIOUS = Path("/obsr/previous")
OUTPUT = Path("/obsr/out")
SDK_TASKS = {
    "do_populate_sdk": "sdk",
    "do_populate_sdk_ext": "sdk-ext",
}
MISSING = {"kind": "missing_target"}
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*(?::[A-Za-z0-9_.+-]+)?")
TASK = re.compile(r"do_[A-Za-z0-9_]+")


def _source(s, path):
    path = Path(path)
    for project, root, layer in sorted(s.layers, key=lambda item: -len(item[2].parts)):
        if path.is_relative_to(layer) and path.resolve().is_relative_to(root):
            return project, path.relative_to(root).as_posix()
    raise ValueError(f"BitBake source is not in a configured layer: {path}")


def _flavor(base, flavor):
    return f"{base}{'-' if ':' in base else ':'}{flavor}"


def _identity(pn, variant, inherits, bpn):
    if variant.startswith("multilib:"):
        ml = variant.split(":", 1)[1]
        return _flavor(pn.removeprefix(ml + "-"), ml)
    if variant == "native" or "native" in inherits:
        return _flavor(pn.removesuffix("-native"), "native")
    if variant == "nativesdk" or "nativesdk" in inherits:
        return _flavor(pn.removeprefix("nativesdk-"), "nativesdk")
    if variant:
        return _flavor(bpn, variant.replace(":", "-"))
    return pn


def unit_signature(hashes):
    encoded = json.dumps(sorted(hashes.items()), separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _target_parts(target, default_task):
    from bb.runqueue import split_mc

    if target.startswith("multiconfig:"):
        target = "mc:" + target.removeprefix("multiconfig:")
    mc, name = split_mc(target)
    name, sep, task = name.partition(":")
    if not sep:
        task = default_task
    elif not task.startswith("do_"):
        task = "do_" + task
    return mc, name, task


def target_argument(target):
    mc, name, task = _target_parts(target, None)
    name = f"mc:{mc}:{name}" if mc else name
    return f"{name}:{task}" if task else name


def _excluded(t, s, mc, name):
    from bb.taskdata import TaskData

    skipped = s.adapter.skipped_recipes(t, mc)
    reasons = TaskData(False, skiplist=skipped).get_reasons(name)
    if reasons:
        return {"kind": "excluded", "details": "\n".join(dict.fromkeys(reasons))}
    return {"kind": "missing_provider", "provider": name} if "/" in name else MISSING


def _event_graph(t, s, targets, default_task):
    """Retry an unresolved group individually so a good target is not lost."""
    def generate(group):
        tree, missing, absent, dangling = dependency_tree(
            t, [target_argument(target) for target in group], default_task,
        )
        if dangling:
            origins = []
            for append in dangling:
                project, path = _source(s, append)
                package = Path(path).stem.split("_", 1)[0]
                origins.append(f"{project}/{package}: {path}")
            raise ValueError("dangling .bbappend files:\n  " + "\n  ".join(origins))
        return tree, missing, absent

    tree, missing, absent = generate(targets)
    if not missing and not absent:
        return tree, {}

    skips = {}
    valid = []
    for target in targets:
        mc, name, _ = _target_parts(target, default_task)
        if len(targets) == 1:
            providers, absent_tasks = missing, absent
        else:
            _, providers, absent_tasks = generate([target])
        if absent_tasks:
            skips[target] = MISSING
        elif providers:
            first = providers[0]
            if not first.isRuntime() and first.getItem() == name:
                skips[target] = _excluded(t, s, mc, name)
            else:
                skips[target] = {"kind": "missing_provider", "provider": first.getItem()}
        else:
            valid.append(target)
    if not valid:
        return {}, skips
    tree, missing, absent = generate(valid)
    if missing or absent:
        raise RuntimeError("BitBake did not resolve the same providers for the remaining targets")
    return tree, skips


def _by_task(tree):
    from bb.runqueue import build_tid, split_mc

    def task_id(dotname):
        key, task = dotname.rsplit(".", 1)
        mc, fn = split_mc(tree["pn"][key]["filename"])
        return build_tid(mc, fn, task)

    names = {dot: task_id(dot) for dot in tree.get("tdepends", {})}
    return {names[dot]: {names[dep] for dep in deps} for dot, deps in tree.get("tdepends", {}).items()}


def _target_units(t, targets, default_task, tree, tids, skips):
    providers = tree.get("providermap", {})
    mappings = {}
    assumed = set((t.config_data.getVar("ASSUME_PROVIDED") or "").split())
    for target in targets:
        if target in skips:
            continue
        mc, name, task = _target_parts(target, default_task)
        if name in {"world", "universe"} or mc == "*":
            continue
        key = f"mc:{mc}:{name}" if mc else name
        provided = providers.get(key) or providers.get(name)
        if key not in tree.get("pn", {}) and provided:
            key = provided[0]
        info = tree.get("pn", {}).get(key)
        if info:
            tid = f"{info['filename']}:{task}"
            if tid in tids:
                mappings[target] = tids[tid][0]
                continue
        if task.endswith("-") and info:
            continue  # BitBake's dependency-only task syntax excludes that task.
        if name in assumed:
            skips[target] = {"kind": "excluded", "details": "Target is in ASSUME_PROVIDED"}
        else:
            skips[target] = MISSING
    return mappings


def _components(edges):
    """Find the strongly connected components without Python recursion."""
    seen = set()
    finished = []
    for start in edges:
        if start in seen:
            continue
        seen.add(start)
        stack = [(start, iter(edges[start]))]
        while stack:
            unit, predecessors = stack[-1]
            dep = next(predecessors, None)
            if dep is None:
                finished.append(unit)
                stack.pop()
            elif dep not in seen:
                seen.add(dep)
                stack.append((dep, iter(edges[dep])))

    dependents = {unit: [] for unit in edges}
    for unit, predecessors in edges.items():
        for dep in predecessors:
            dependents[dep].append(unit)
    component = {}
    for start in reversed(finished):
        if start in component:
            continue
        component[start] = start
        stack = [start]
        while stack:
            unit = stack.pop()
            for dependent in dependents[unit]:
                if dependent not in component:
                    component[dependent] = start
                    stack.append(dependent)
    return component


def _provider_files(tree, key):
    """Resolve declared DEPENDS entries to selected BitBake filenames."""
    mc = key.split(":", 2)[1] if key.startswith("mc:") else ""
    prefix = f"mc:{mc}:" if mc else ""
    result = set()
    for name in tree["depends"].get(key, ()):
        qualified = prefix + name
        provider = tree["providermap"].get(qualified) or tree["providermap"].get(name)
        if provider:
            selected = provider[0]
            in_config = selected.startswith(prefix) if mc else not selected.startswith("mc:")
            if in_config:
                qualified = selected
        if qualified in tree["pn"]:
            result.add(tree["pn"][qualified]["filename"])
    return result


def _scheduling_dependencies(tree, owners, edges):
    """Keep all inter-component edges and only build-provider edges in cycles."""
    component = _components(edges)
    keys = {info["filename"]: key for key, info in tree["pn"].items()}
    providers = {}
    result = {}
    for unit, predecessors in edges.items():
        ordering = {dep for dep in predecessors if component[dep] != component[unit]}
        internal = predecessors - ordering
        if internal:
            fn = owners[unit]
            if fn not in providers:
                providers[fn] = _provider_files(tree, keys[fn])
            ordering.update(dep for dep in internal if owners[dep] in providers[fn])
        result[unit] = ordering

    try:
        TopologicalSorter(result).prepare()
    except CycleError as error:
        cycle = _components(result)
        involved = sorted(unit for unit, deps in result.items()
                          if any(cycle[dep] == cycle[unit] for dep in deps))
        raise ValueError("unsupported BitBake build-provider cycle: " + ", ".join(involved)) from error
    return result


def _recipes(s, t, tree, deps, details):
    from bb.cache import virtualfn2realfn
    from sources import download_requirements

    tids = {}
    reports = {}
    signatures = defaultdict(dict)
    paths = defaultdict(dict)
    files = defaultdict(list)
    owners = {}
    for tid in deps:
        fn, task = tid.rsplit(":", 1)
        files[fn].append(task)
    metadata, unihashes, archives, checksums = plan_metadata(
        t, dict(files), details, details and bool(s.request.get("previous")),
    )
    by_file = {info["filename"]: info for info in tree["pn"].values()}
    outputs = defaultdict(list)
    for fn, tasks in files.items():
        pn, bpn, appended, sources = metadata[fn]
        realfile, variant, mc = virtualfn2realfn(fn)
        project, path = _source(s, realfile)
        inherits = {Path(name).stem for name in by_file[fn]["inherits"] or ()}
        base = _identity(pn, variant, inherits, bpn)
        if mc:
            base = _flavor(base, f"mc-{mc}")
        appends = [
            {"layer": layer, "path": append}
            for layer, append in (_source(s, name) for name in appended)
        ]
        needed = download_requirements(s, sources) if sources else []
        for task in tasks:
            sdk = SDK_TASKS.get(task)
            unit = _flavor(base, sdk) if sdk else base
            if not UNIT.fullmatch(unit) or not TASK.fullmatch(task):
                raise ValueError(f"BitBake unit or task cannot be represented: {unit}:{task}")
            kind = "sdk" if sdk else "image" if "image" in inherits else "recipe"
            if unit not in reports:
                owners[unit] = fn
                reports[unit] = {
                    "unit": unit, "pn": pn, "kind": kind, "layer": project,
                    "recipe_path": path, "appends": appends, "dependencies": [],
                    "missing_sstate": [], "downloads": needed if not sdk else [],
                }
            elif owners[unit] != fn:
                raise ValueError(f"multiple BitBake recipes map to OBS unit {unit}")
            tid = f"{fn}:{task}"
            tids[tid] = (unit, task)
            signatures[unit][task] = unihashes[tid]
            if details:
                output = s.tmp / "obsr-sigdata" / unit / (task + ".sigdata")
                paths[unit][task] = output
                outputs[fn].append((task, str(output)))
    if outputs:
        dump_sigdata(t, dict(outputs))
    for tid in missing_sstate(t.config_data, archives):
        unit, task = tids[tid]
        reports[unit]["missing_sstate"].append(task)
    edges = {unit: set() for unit in reports}
    for tid, predecessors in deps.items():
        unit, _ = tids[tid]
        edges[unit].update(tids[dep][0] for dep in predecessors if tids[dep][0] != unit)
    scheduled = _scheduling_dependencies(tree, owners, edges)
    for unit, report in reports.items():
        report["signature"] = unit_signature(signatures[unit])
        report["dependencies"] = sorted(scheduled[unit])
        report["missing_sstate"].sort()
    return reports, tids, paths, edges, checksums


def _previous_file(path):
    root = PREVIOUS.resolve()
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError("previous sigdata path is outside /obsr/previous")
    if not resolved.is_file():
        raise ValueError(f"previous sigdata is not a file: {path}")
    return resolved


VARIABLE = re.compile(
    r"(?:Variable (\S+) value changed|List of dependencies for variable (\S+) changed|"
    r"Dependency on [Vv]ariable (\S+) was (?:added|removed))"
)
FILE = re.compile(r"(?:Checksum for file (.*?) changed from |"
                  r"Dependency on checksum of file (.*?) was (?:added|removed))")


def _attribution(s, reports, sigdata, inputs, edges):
    previous = s.request.get("previous")
    if not previous:
        return
    before = {unit["unit"]: unit for unit in previous.get("units", [])}
    old_revs = previous.get("revisions", {})
    revisions = s.request.get("revisions", {})
    old_layers = {layer["project"]: layer.get("commit") for layer in previous.get("layers", [])}
    changed_layers = {
        layer["project"]: layer["commit"] for layer in s.request.get("layers", [])
        if layer.get("commit") and old_layers.get(layer["project"]) != layer["commit"]
    }
    layer_paths = previous.get("layer_paths", {})
    changed = {
        unit for unit, report in reports.items()
        if unit in before and before[unit]["signature"] != report["signature"]
    }
    local_origins = {}
    dependencies = {}
    for unit in sorted(changed):
        report = reports[unit]
        old = before[unit]
        direct = []
        variables = set()
        files = set()
        old_appends = {(a["layer"], a["path"]) for a in old.get("appends", [])}
        new_appends = {(a["layer"], a["path"]) for a in report["appends"]}
        files.update(old_appends ^ new_appends)
        metadata = old_appends | new_appends | {(report["layer"], report["recipe_path"])}
        candidates = metadata | inputs[unit]
        candidates.update((layer, path) for layer, paths in layer_paths.items() for path in paths)
        for task, former in previous.get("sigdata", {}).get(unit, {}).items():
            if task not in sigdata[unit]:
                continue
            after = sigdata[unit][task]
            if not after.is_file():
                continue  # OE deliberately does not dump locked task signatures.
            lines = compare_sigfiles(_previous_file(former), after)
            if not lines:
                continue
            after.with_suffix(".diff").write_text("\n".join(lines) + "\n", encoding="utf-8")
            for line in lines:
                if match := VARIABLE.match(line):
                    variables.add(next(value for value in match.groups() if value is not None))
                elif match := FILE.match(line):
                    filename = next(value for value in match.groups() if value is not None)
                    if Path(filename).is_absolute():
                        try:
                            files.add(_source(s, filename))
                        except ValueError:
                            continue
                    else:
                        matches = {(layer, path) for layer, path in candidates
                                   if path == filename or path.endswith("/" + filename.removeprefix("./"))}
                        if len(matches) == 1:
                            files.update(matches)
        files.update((layer, path) for layer, path in metadata
                     if path in layer_paths.get(layer, ()))
        direct.extend({"kind": "variable", "name": variable} for variable in sorted(variables))
        direct.extend({"kind": "file", "layer": layer, "path": path} for layer, path in sorted(files))
        dependencies[unit] = sorted(
            (edges[unit] & changed)
            | (set(report["dependencies"]) ^ set(old.get("dependencies", [])))
        )
        direct.extend({"kind": "dependency", "unit": dep}
                      for dep in dependencies[unit] if dep in reports)
        report["reason"] = {"direct": direct}
        pn = report["pn"]
        if pn in revisions and revisions[pn] != old_revs.get(pn):
            local_origins[unit] = {"kind": "autorev", "pn": pn, "revision": revisions[pn]}
        else:
            layers = {layer for layer, _ in files} & changed_layers.keys()
            if not layers and variables:
                layers = {layer for layer, _ in (old_appends | new_appends)} | {report["layer"]}
                layers &= changed_layers.keys()
                if not layers and len(changed_layers) == 1:
                    layers = changed_layers.keys()
            if len(layers) == 1:
                layer = next(iter(layers))
                local_origins[unit] = {
                    "kind": "layer_commit", "layer": layer, "commit": changed_layers[layer],
                }
            elif files or variables:
                local_origins[unit] = None

    for unit in sorted(changed):
        roots = set()
        pending = [unit]
        seen = set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            deps = [dep for dep in dependencies.get(current, ()) if dep in changed]
            if current in local_origins or not deps:
                roots.add(current)
            else:
                pending.extend(deps)
        if len(roots) == 1:
            root = roots.pop()
            reason = reports[unit]["reason"]
            reason["root_unit"] = root
            if origin := local_origins.get(root):
                reason["origin"] = origin


def snapshot(s, targets=None, *, details=False):
    """Return the wire report and native task graph used by build event handling."""
    targets = list(s.request["targets"] if targets is None else targets)
    skips = {}
    deps = {}
    reports = {}
    tids = {}
    mappings = {}
    paths = {}
    edges = {}
    inputs = defaultdict(set)
    extra_conf = [plan_configuration(s)] if targets else ()
    with s.tinfoil(config_only=True, extra_conf=extra_conf) as t:
        task = t.config_data.getVar("BB_DEFAULT_TASK") or "build"
        if not task.startswith("do_"):
            task = "do_" + task
        if targets:
            prepare_plan(t, s)
            tree, skips = _event_graph(t, s, targets, task)
            if s.request.get("cache", {}).get("parse"):
                wait_for_plan_cache(t)
            deps = _by_task(tree)
            if deps:
                reports, tids, paths, edges, checksums = _recipes(s, t, tree, deps, details)
                for tid, files in checksums.items():
                    for filename in files:
                        try:
                            inputs[tids[tid][0]].add(_source(s, filename))
                        except ValueError:
                            continue  # Some checksums are for downloads or workspace files.
            mappings = _target_units(t, targets, task, tree, tids, skips)
        if details and reports:
            from sources import uninative_requirement

            if needed := uninative_requirement(s, t.config_data):
                for unit in set(mappings.values()) or set(reports):
                    if needed not in reports[unit]["downloads"]:
                        reports[unit]["downloads"].append(needed)
    if details:
        _attribution(s, reports, paths, inputs, edges)
    report = {
        "schema_version": 1,
        "units": [reports[unit] for unit in sorted(reports)],
        "skipped_targets": skips,
    }
    return report, {"tids": tids, "deps": deps, "targets": mappings}


def run(s):
    report, graph = snapshot(s, details=True)
    if OUTPUT.is_dir():
        (OUTPUT / "targets.json").write_text(
            json.dumps({"schema_version": 1, "targets": graph["targets"]}),
            encoding="utf-8",
        )
    return report
