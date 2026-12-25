# SPDX-License-Identifier: GPL-2.0-only
"""Planner extensions to the pinned BitBake cooker's recipe cache."""

from copy import copy
import hashlib
import json
from pathlib import Path
import subprocess

import bb.cache
import bb.command
import bb.fetch2
import bb.parse

from session import validate_datastore
from sources import source_descriptors

from .concurrency import CONCURRENCY, install_immediate_tracking, signed_immediate_inputs


class PlanInputs:
    def __init__(self, expected, revisions):
        self.expected = expected
        self.revisions = revisions
        self.top = Path(expected["TOPDIR"])
        self.dl = Path(expected["DL_DIR"])

    def validate(self, data, *, recipe):
        validate_datastore(data, self.expected, self.top, self.revisions, recipe=recipe)


class PlanRecipeInfo(bb.cache.RecipeInfoCommon):
    # Bump when changing cached metadata or policy. BitBake checks that this
    # cache and its core cache both exist before using either for a recipe.
    cachefile = "bb_cache_obsr_plan_3.dat"
    inputs = None

    def __init__(self, filename, d):
        if d.getVar("__SKIPPED", False):
            return
        self.bpn = d.getVar("BPN")
        self.appends = self.listvar("__BBAPPEND", d)
        self.sources = ()
        self.error = None
        self.source_error = None
        inputs = d.getVar("__obsr_siggen_inputs", False)
        values = inputs[2] if inputs is not None else d.getVar("__siggen_varvals", False)
        self.immediate = signed_immediate_inputs(d, values)
        try:
            self.inputs.validate(d, recipe=True)
        except ValueError as error:
            self.error = str(error)
            return
        if "do_fetch" in (d.getVar("__BBTASKS", False) or ()):
            try:
                self.sources = source_descriptors(self.inputs, d)
            except (ValueError, bb.fetch2.BBFetchException, bb.data_smart.ExpansionError) as error:
                # A malformed source is only relevant to a selected do_fetch.
                self.source_error = str(error)

    @classmethod
    def init_cacheData(cls, cachedata):
        cachedata.obsr_recipes = {}

    def add_cacheData(self, cachedata, fn):
        cachedata.obsr_recipes[fn] = self


class KirkstoneSiggenRecipeInfo(bb.cache.RecipeInfoCommon):
    """The 2.0 equivalent of 2.8's native SiggenRecipeInfo."""

    cachefile = "bb_cache_obsr_kirkstone_siggen_1.dat"

    def __init__(self, filename, d):
        if not d.getVar("__SKIPPED", False):
            self.inputs = d.getVar("__obsr_siggen_inputs", False)

    @classmethod
    def init_cacheData(cls, cachedata):
        cachedata.obsr_siggen = {}

    def add_cacheData(self, cachedata, fn):
        cachedata.obsr_siggen[fn] = self.inputs


def _capture_kirkstone_inputs(siggen):
    from bb.cache import realfn2virtual

    finalise = siggen.finalise

    def save_inputs(fn, d, variant):
        finalise(fn, d, variant)
        mc = d.getVar("__BBMULTICONFIG", False) or ""
        key = realfn2virtual(fn, variant, mc)
        d.setVar("__obsr_siggen_inputs", (
            siggen.taskdeps[key], siggen.gendeps[key], siggen.lookupcache[key],
        ))

    siggen.finalise = save_inputs


def _prepare_plan(_commands, command, args):
    release, expected, revisions, persist = args
    PlanRecipeInfo.inputs = PlanInputs(expected, revisions)
    cooker = command.cooker
    # Some managed variables are not part of BitBake's configuration hash.
    # They still affect the cached policy checks (e.g. a recipe's -j override).
    policy = json.dumps((expected, revisions), sort_keys=True).encode()
    cooker.data_hash += "-" + hashlib.sha256(policy).hexdigest()
    cooker.caches_array.append(PlanRecipeInfo)
    if release == "kirkstone":
        _capture_kirkstone_inputs(bb.parse.siggen)
        cooker.caches_array.append(KirkstoneSiggenRecipeInfo)
    else:
        cooker.caches_array.append(bb.cache.SiggenRecipeInfo)
    if not persist:
        # CacheData still serves the runqueue; only the write of these
        # per-invocation recipe records to disk is unnecessary.
        bb.cache.Cache.sync = _discard_cache
    return True


def _discard_cache(cache):
    cache.depends_cache.clear()


def _wait_for_cache(_commands, command, _args):
    # The upstream parser writes its caches on a background thread. A short
    # planner invocation can otherwise exit while the extra caches are open.
    command.cooker.parser.final_cleanup()
    command.finishAsyncCommand()


_wait_for_cache.needcache = False


def _sstate_namespace(d):
    original = d.getVar("NATIVELSBSTRING")
    if not d.getVar("uninative_event_fetchloader", False):
        return original
    # A clean planner has no loader yet. Its matching build runs the upstream
    # BuildStarted handler after fetching the configured loader. Match its
    # host-glibc check and enable_uninative's GCC-specific archive namespace.
    glibc = subprocess.check_output(["ldd", "--version"], text=True).splitlines()[0].split()[-1]
    if bb.utils.vercmp_string(d.getVar("UNINATIVE_MAXGLIBCVERSION"), glibc) < 0:
        return original
    return d.expand("${@'universal%s' % oe.utils.host_gcc_version(d)}")


def _archive(tid, task, hashfn, unihash, d, namespaces, mc):
    # Same BB_HASHFILENAME / shared-work rules as OE's sstate_checkhashes.
    parts = hashfn.split(" ", 2)
    if len(parts) != 3:
        raise ValueError(f"invalid BB_HASHFILENAME for setscene task {tid}")
    native, spec, shared_spec = parts
    name = task.removeprefix("do_")
    if shared_spec and name in {"fetch", "unpack", "patch", "populate_lic", "preconfigure"}:
        spec, prefix = shared_spec, ""
    elif native == "True":
        if mc not in namespaces:
            namespaces[mc] = _sstate_namespace(d)
        prefix = namespaces[mc] + "/"
    else:
        prefix = ""
    path = bb.utils.better_eval("generate_sstatefn(spec, unihash, name, False, d)",
                               {"spec": spec, "unihash": unihash, "name": name, "d": d})
    return prefix + path


def _metadata(_commands, command, args):
    files, details, attribution = args
    cooker = command.cooker
    siggen = bb.parse.siggen
    recipes, hashes, archives, checksums = {}, {}, [], {}
    namespaces = {}
    from bb.cache import virtualfn2realfn

    for fn, tasks in files.items():
        _, _, mc = virtualfn2realfn(fn)
        cache = cooker.recipecaches[mc]
        recipe = cache.obsr_recipes[fn]
        pn = cache.pkg_fn[fn]
        if recipe.error:
            return f"{pn}: {recipe.error}", None
        if "do_fetch" in tasks and recipe.source_error:
            return f"{pn}: {recipe.source_error}", None
        recipes[fn] = (pn, recipe.bpn, recipe.appends,
                       recipe.sources if details and "do_fetch" in tasks else ())
        if hasattr(cache, "obsr_siggen"):
            taskdeps = cache.obsr_siggen[fn][0]
        else:
            taskdeps = cache.siggen_taskdeps[fn]
        for task in tasks:
            tid = f"{fn}:{task}"
            deps = taskdeps[task]
            forbidden = CONCURRENCY.intersection(deps)
            for name, origins in recipe.immediate.items():
                if name == task or name in deps:
                    forbidden.update(origins)
            if forbidden:
                return f"{pn}:{task}: concurrency variables in task signature: {', '.join(sorted(forbidden))}", None
            unihash = hashes[tid] = siggen.get_unihash(tid)
            if details and tid in siggen.setscenetasks:
                d = cooker.databuilder.mcdata[mc]
                archives.append((tid, _archive(tid, task, cache.hashfn[fn], unihash, d, namespaces, mc)))
            if attribution and (cs := siggen.file_checksum_values.get(tid)):
                checksums[tid] = [path for path, _ in cs]
    return None, (recipes, hashes, archives, checksums)


def _dump(_commands, command, args):
    outputs, = args
    from bb.cache import virtualfn2realfn

    siggen = bb.parse.siggen
    for fn, paths in outputs.items():
        _, _, mc = virtualfn2realfn(fn)
        cache = command.cooker.recipecaches[mc]
        dumper = siggen
        if hasattr(cache, "obsr_siggen"):
            # 2.0's upstream dumper reads its parser instance fields. Don't
            # mutate the runqueue siggen or re-finalise the recipe to fill them.
            dumper = copy(siggen)
            deps, gendeps, varvals = cache.obsr_siggen[fn]
            dumper.taskdeps = {fn: deps}
            dumper.gendeps = {fn: gendeps}
            dumper.lookupcache = {fn: varvals}
        stamp = "customfile:" + cache.stamp[fn]
        for task, path in paths:
            dumper.dump_sigtask(fn, task, path, stamp)
    return True


def install():
    """Register runner-owned RPCs on this private Tinfoil server."""
    install_immediate_tracking()
    commands = bb.command.CommandsSync
    commands.obsrPreparePlan = _prepare_plan
    bb.command.CommandsAsync.obsrWaitForPlanCache = _wait_for_cache
    commands.obsrPlanMetadata = _metadata
    commands.obsrDumpPlanSigdata = _dump
    return True
