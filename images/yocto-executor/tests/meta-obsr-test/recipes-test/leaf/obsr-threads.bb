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

OBSR_TEST_CAPTURE := "${OBSR_TEST_MAKE}"
do_obsr_immediate() {
    printf '%s\n' "${OBSR_TEST_CAPTURE}"
}
addtask obsr_immediate

OBSR_TEST_THREADS := "${@d.getVar('BB_NUMBER_THREADS')}"
OBSR_TEST_THREAD_CAPTURE := "${OBSR_TEST_THREADS}"
OBSR_TEST_THREAD_CAPTURE += "suffix"
do_obsr_immediate_threads() {
    printf '%s\n' "${OBSR_TEST_THREAD_CAPTURE}"
}
addtask obsr_immediate_threads

OBSR_TEST_OVERWRITTEN := "${PARALLEL_MAKE}"
OBSR_TEST_OVERWRITTEN = "constant"
OBSR_TEST_INACTIVE = "constant"
OBSR_TEST_INACTIVE:unmatched := "${BB_NUMBER_THREADS}"
do_obsr_immediate_excluded() {
    printf '%s\n' "${OBSR_TEST_CAPTURE}" "${OBSR_TEST_OVERWRITTEN}" "${OBSR_TEST_INACTIVE}"
}
do_obsr_immediate_excluded[vardepsexclude] += "OBSR_TEST_CAPTURE"
addtask obsr_immediate_excluded
