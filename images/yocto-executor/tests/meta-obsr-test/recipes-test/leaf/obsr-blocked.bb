# SPDX-License-Identifier: MIT
SUMMARY = "Target blocked by a failed prerequisite"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

do_obsr_report() {
    bbfatal "this task must not run"
}
do_obsr_report[depends] = "obsr-fail:do_obsr_report"
addtask obsr_report
