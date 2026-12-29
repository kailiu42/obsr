# SPDX-License-Identifier: GPL-2.0-or-later

# The only payloads are boot images, not files for the RPM build-root policy
# scripts to strip, compress or rewrite.
%global __os_install_post %{nil}
%global debug_package %{nil}

Name:           kernel-obs-build
Version:        1
Release:        0
Summary:        Project boot images for OBSR KVM builds
License:        GPL-2.0-or-later
URL:            https://github.com/kailiu42/obsr
Source0:        build-images.sh
Source1:        dracut.conf
ExclusiveArch:  x86_64
BuildRequires:  bash
BuildRequires:  coreutils
BuildRequires:  cpio
BuildRequires:  diffutils
BuildRequires:  dracut
BuildRequires:  e2fsprogs
BuildRequires:  file
BuildRequires:  grep
BuildRequires:  gzip
BuildRequires:  kernel-default
BuildRequires:  kmod
AutoReqProv:    no

%description
A matching Linux kernel and initial RAM file system for project-controlled
KVM builds. The worker supplies the guest runner separately.

%install
bash "%{SOURCE0}" "%{SOURCE1}" "%{buildroot}"

%files
%attr(0644,root,root) /.build.kernel.kvm
%attr(0644,root,root) /.build.initrd.kvm

%changelog
* Tue Dec 29 2026 OBSR Maintainers <kailiu42@users.noreply.github.com> - 1-0
- Package the project kernel and initial RAM file system for native KVM builds.
