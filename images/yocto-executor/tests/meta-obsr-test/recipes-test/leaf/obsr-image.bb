# SPDX-License-Identifier: MIT
SUMMARY = "Small source-free image exercising OE-Core deploy and license manifests"
LICENSE = "CLOSED"
INHIBIT_DEFAULT_DEPS = "1"

inherit baremetal-image license_image

COMPATIBLE_HOST:libc-glibc:class-target = ".*"
EXTRA_IMAGEDEPENDS = ""
IMAGE_LINK_NAME = "${PN}-${MACHINE}"
IMAGE_NAME = "${IMAGE_LINK_NAME}-build"
IMAGE_NAME:task-rootfs = "${IMAGE_LINK_NAME}-${BB_UNIHASH}"
ROOTFS_POSTPROCESS_COMMAND = ""
ROOTFS_POSTUNINSTALL_COMMAND = ""

# This image has no package or firmware sources; retain the real image tasks
# but omit the standard compiler, packaging and recursive license dependencies.
deltask do_install
do_rootfs[recrdeptask] = ""
do_populate_lic_deploy[recrdeptask] = ""

do_obsr_install() {
    install -d "${D}${base_libdir}/firmware"
    printf 'fixture binary\n' > "${D}${base_libdir}/firmware/${BAREMETAL_BINNAME}.bin"
    printf 'fixture image\n' > "${D}${base_libdir}/firmware/${BAREMETAL_BINNAME}.elf"
}
do_obsr_install[dirs] = "${WORKDIR}"
addtask obsr_install before do_rootfs
