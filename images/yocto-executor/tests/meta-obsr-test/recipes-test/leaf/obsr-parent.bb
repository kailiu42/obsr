# SPDX-License-Identifier: MIT
SUMMARY = "Consumer of a leaf task"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

do_obsr_report() {
    :
}
do_obsr_report[depends] = "obsr-leaf:do_obsr_report"
addtask obsr_report
