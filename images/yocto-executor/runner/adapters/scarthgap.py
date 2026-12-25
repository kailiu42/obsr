# SPDX-License-Identifier: GPL-2.0-only
"""BitBake 2.8 and scarthgap metadata."""

from . import SIGGEN, dependency_tree, evaluate, missing_sstate, task_metadata


def skipped_recipes(t, mc):
    return t.get_skipped_recipes(mc)


def dump_sigdata(d, fn, paths):
    # 2.8 keeps the variable dependency lists in a separate optional cache.
    # Populate the dump's private cache from the fully parsed recipe instead
    # of enabling and persisting that cache for every recipe in the layers.
    evaluate(
        d,
        "(lambda siggen: (siggen.setup_datacache_from_datastore(arg[0], d), "
        "[siggen.dump_sigtask(arg[0], task, path, 'customfile:' + d.getVar('STAMP')) "
        f"for task, path in arg[1]])[1])(__import__('copy').copy({SIGGEN}))",
        [fn, paths],
    )
