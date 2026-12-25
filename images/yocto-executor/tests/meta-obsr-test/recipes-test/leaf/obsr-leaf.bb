# SPDX-License-Identifier: MIT
SUMMARY = "Leaf with a task shared by target, native and multilib variants"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"
BBCLASSEXTEND = "native"

OBSR_TEST_GREETING = "hello"
do_obsr_report() {
    printf '%s\n' "${OBSR_TEST_GREETING}" > "${T}/greeting"
}
addtask obsr_report
