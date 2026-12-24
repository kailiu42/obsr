Name: kernel-obs-build
Version: 1
Release: 1
Summary: Project boot pair for isolated native KVM acceptance
License: GPL-2.0-only
ExclusiveArch: x86_64 aarch64
Source0: kernel
%if 0%{?qa_bad_package} == 0
Source1: initrd
%endif
%define debug_package %{nil}
%define __os_install_post %{nil}

%description
Packages the operator's test kernel and matching initrd with OBS boot member names.

%install
install -Dm644 "%{SOURCE0}" "%{buildroot}/.build.kernel.kvm"
%if 0%{?qa_bad_package} == 0
install -Dm644 "%{SOURCE1}" "%{buildroot}/.build.initrd.kvm"
%endif
printf '%s\n' '%{_target_cpu}' >"%{buildroot}/.build.hostarch.kvm"

%files
/.build.kernel.kvm
%if 0%{?qa_bad_package} == 0
/.build.initrd.kvm
%endif
/.build.hostarch.kvm
