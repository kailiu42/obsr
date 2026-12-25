# SPDX-License-Identifier: GPL-2.0-only
"""BitBake 2.8 and scarthgap metadata."""


def skipped_recipes(t, mc):
    return t.get_skipped_recipes(mc)
