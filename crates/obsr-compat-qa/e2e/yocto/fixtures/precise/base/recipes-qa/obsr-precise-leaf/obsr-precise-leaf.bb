# SPDX-License-Identifier: MIT
SUMMARY = "Leaf package for the OBSR Yocto precise-build acceptance image"
LICENSE = "CLOSED"
S = "${WORKDIR}"
INHIBIT_DEFAULT_DEPS = "1"
DEPENDS = "zlib"

require obsr-precise-leaf-marker.inc

do_install() {
    install -d "${D}${datadir}/${BPN}"
    printf '%s\n' "${OBSR_PRECISE_LEAF_MARKER}" > "${D}${datadir}/${BPN}/marker"
    # Observe the staged dependency, not a file shared directly with the zlib recipe.
    test -f "${RECIPE_SYSROOT}${includedir}/zlib.h"
    sed -n 's/^#define OBSR_PRECISE_ZLIB_PAYLOAD /zlib-payload=/p' \
        "${RECIPE_SYSROOT}${includedir}/zlib.h" >> "${D}${datadir}/${BPN}/marker"
}
