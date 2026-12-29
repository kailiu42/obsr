# Use OE's genuine package writer and ptest split in both BitBake versions.
PACKAGE_CLASSES = "package_deb"
DISTRO_FEATURES:append = " ptest"
PREFERRED_PROVIDER_virtual/obsr-policy-a = "obsr-check-a"
