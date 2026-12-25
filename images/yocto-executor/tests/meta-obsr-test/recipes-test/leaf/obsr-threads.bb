# SPDX-License-Identifier: MIT
SUMMARY = "Task that incorrectly incorporates scheduling resources into its inputs"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

do_obsr_report() {
    printf '%s\n' "${BB_NUMBER_THREADS}"
}
do_obsr_report[vardeps] += "BB_NUMBER_THREADS"
addtask obsr_report

OBSR_TEST_MAKE = "${PARALLEL_MAKE}"
do_obsr_parallel() {
    printf '%s\n' "${OBSR_TEST_MAKE}"
}
addtask obsr_parallel
