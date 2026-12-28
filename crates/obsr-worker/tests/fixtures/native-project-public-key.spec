# SPDX-License-Identifier: GPL-2.0-or-later
# needspubkeyforbuild
Name:           obsr-native-project-public-key
Version:        1
Release:        1
Summary:        OBSR native project public key fixture
License:        GPL-2.0-or-later

%description
Checks that the worker supplies the OpenPGP public key in the RPM source directory.

%build
printf '%s  %s\n' '@SHA256@' '%{_sourcedir}/_pubkey' | sha256sum --check --status || exit 1
echo obsr-native-project-public-key-verified

%install
install -D -m 0644 /dev/null %{buildroot}%{_datadir}/obsr-native-project-public-key

%files
%{_datadir}/obsr-native-project-public-key
