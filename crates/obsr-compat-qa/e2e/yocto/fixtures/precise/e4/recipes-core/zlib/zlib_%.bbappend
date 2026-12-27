# SPDX-License-Identifier: MIT
do_install:append() {
    printf '\n#ifndef OBSR_PRECISE_ZLIB_PAYLOAD\n#define OBSR_PRECISE_ZLIB_PAYLOAD 2\n#endif\n' \
        >> "${D}${includedir}/zlib.h"
}
