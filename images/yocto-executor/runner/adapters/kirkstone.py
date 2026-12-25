# SPDX-License-Identifier: GPL-2.0-only
"""BitBake 2.0 and kirkstone metadata."""

from . import dependency_tree, dump_sigdata, missing_sstate, task_metadata


def skipped_recipes(t, mc):
    from bb.cache import virtualfn2realfn

    # The 2.0 command returns every configuration and takes no mc argument.
    return {
        fn: skipped for fn, skipped in t.get_skipped_recipes().items()
        if virtualfn2realfn(fn)[2] == mc
    }
