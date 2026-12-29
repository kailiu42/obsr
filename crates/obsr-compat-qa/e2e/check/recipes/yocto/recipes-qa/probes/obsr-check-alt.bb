# SPDX-License-Identifier: MIT
SUMMARY = "Unselected alternate provider for the check-policy probe"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"
PROVIDES += "virtual/obsr-policy-a"

do_obsr_report() {
    bbfatal "OBSR_YOCTO_UNEXPECTED_PROVIDER"
}
addtask obsr_report
