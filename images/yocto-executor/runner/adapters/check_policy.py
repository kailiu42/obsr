# SPDX-License-Identifier: GPL-2.0-only
"""Apply the frozen unit policy through BitBake's native noexec path."""

from build_observations import recipe_unit, task_unit
from plan import TASK, UNIT


TEST_TASKS = frozenset(("do_check", "do_test", "do_ptest"))
_METADATA = "obsr_check_metadata"


def disabled_units(value):
    if (not isinstance(value, list) or not value
            or any(not isinstance(unit, str) or len(unit) > 255 or not UNIT.fullmatch(unit)
                   for unit in value)
            or any(left >= right for left, right in zip(value, value[1:]))):
        raise ValueError("check_disabled_units must be nonempty, sorted, unique OBS unit names")
    return tuple(value)


def _bind(runqueue, disabled):
    from bb.cache import virtualfn2realfn

    owners, recipes, selected = {}, {}, {}
    applicable = set()
    for tid in runqueue.runtaskentries:
        fn, task = tid.rsplit(":", 1)
        if fn not in recipes:
            _, variant, mc = virtualfn2realfn(fn)
            cache = runqueue.dataCaches[mc]
            task_deps = cache.task_deps[fn]
            bpn, output_tasks = task_deps[_METADATA]
            inherited = cache.inherits.get(fn) or ()
            inherits = {name for name in ("native", "nativesdk")
                        if any(path.endswith(f"/{name}.bbclass") for path in inherited)}
            recipes[fn] = (recipe_unit(cache.pkg_fn[fn], variant, inherits, bpn, mc),
                           task_deps, output_tasks)
        base, task_deps, output_tasks = recipes[fn]
        unit = task_unit(base, task)
        if not UNIT.fullmatch(unit) or not TASK.fullmatch(task):
            raise ValueError(f"BitBake unit or task cannot be represented: {unit}:{task}")
        if owners.setdefault(unit, fn) != fn:
            raise ValueError(f"multiple BitBake recipes map to OBS unit {unit}")
        if unit not in disabled or task not in TEST_TASKS:
            continue
        applicable.add(unit)
        if tid in runqueue.target_tids:
            raise ValueError(f"check policy conflicts with explicitly requested {unit}:{task}")
        if tid in runqueue.runq_setscene_tids or task in output_tasks:
            raise ValueError(f"check policy cannot skip output-producing {unit}:{task}")
        if task not in task_deps.get("noexec", ()):
            selected[tid] = (task_deps, task)

    if missing := disabled - owners.keys():
        raise ValueError(f"check_disabled_units missing from BitBake graph: {sorted(missing)}")
    return selected, disabled - applicable


def install(disabled):
    from bb.cache import CoreRecipeInfo
    from bb.runqueue import RunQueue, RunQueueExecute, runQueuePrepare

    capture = CoreRecipeInfo.__init__
    initialize = RunQueueExecute.__init__
    execute = RunQueue._execute_runqueue

    def capture_recipe(info, filename, data):
        capture(info, filename, data)
        if not info.skipped:
            output_tasks = set((data.getVar("SSTATETASKS") or "").split())
            output_tasks.update(task for task in TEST_TASKS
                                if any(data.getVarFlag(task, flag, False) for flag in
                                       ("sstate-inputdirs", "sstate-outputdirs", "sstate-plaindirs")))
            info.task_deps = {**info.task_deps, _METADATA: (
                data.getVar("BPN"), output_tasks & TEST_TASKS)}

    def set_noexec(queue):
        for task_deps, task in queue.obsr_check_flags:
            previous = task_deps.get("noexec")
            queue.obsr_check_original.append((task_deps, previous))
            task_deps["noexec"] = [*(previous or ()), task]

    def initialize_with_policy(executor, queue):
        # Both releases have finalized the graph and signatures here, but have
        # not yet initialized setscene. The cooker owns the only task flag we
        # change; BitBake still decides setscene coverage, stamps and execution.
        try:
            selected, inapplicable = _bind(queue.rqdata, disabled)
        except (KeyError, ValueError) as error:
            # Both cookers turn SystemExit into a failed build command.
            raise SystemExit(f"OBSR check policy: {error}") from error
        queue.obsr_check_tasks = sorted(selected)
        queue.obsr_check_inapplicable = sorted(inapplicable)
        queue.obsr_check_flags = tuple(selected.values())
        set_noexec(queue)
        initialize(executor, queue)

    def execute_with_policy(queue):
        # Recipe caches are shared with a possible reprepare after failure.
        # Apply flags only while BitBake dispatches this prepared runqueue.
        queue.obsr_check_original = []
        try:
            if queue.state == runQueuePrepare:
                queue.obsr_check_tasks = ()
                queue.obsr_check_inapplicable = ()
                queue.obsr_check_flags = ()
            elif queue.obsr_check_flags:
                set_noexec(queue)
            return execute(queue)
        finally:
            for task_deps, previous in reversed(queue.obsr_check_original):
                if previous is None:
                    del task_deps["noexec"]
                else:
                    task_deps["noexec"] = previous

    CoreRecipeInfo.cachefile = "bb_cache_obsr_check_1.dat"
    CoreRecipeInfo.__init__ = capture_recipe
    RunQueueExecute.__init__ = initialize_with_policy
    RunQueue._execute_runqueue = execute_with_policy
