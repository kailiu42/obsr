# SPDX-License-Identifier: MIT
SUMMARY = "Report root for the cached dependency"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

do_obsr_report() {
    :
}
do_obsr_report[depends] = "obsr-check-dependency:do_deploy"
addtask obsr_report
