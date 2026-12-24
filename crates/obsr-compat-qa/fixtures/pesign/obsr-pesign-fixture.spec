# SPDX-License-Identifier: GPL-2.0-only
# needssslcertforbuild
%undefine _build_create_debug
%global debug_package %{nil}
%global kbuild /usr/src/linux-6.12.0-160000.39-obj/x86_64/default

Name:           obsr-pesign-fixture
Version:        1
Release:        1
Summary:        Kernel module and EFI signing compatibility fixture
License:        GPL-2.0-only
Group:          Development/Tools/Other
Source0:        fixture.c
Source1:        fixture-efi.c
Source2:        Kbuild
Source3:        pass.txt
ExclusiveArch:  x86_64
BuildRequires:  binutils
BuildRequires:  gcc13
BuildRequires:  kernel-default-devel = 6.12.0-160000.39.1
BuildRequires:  make
BuildRequires:  pesign-obs-integration

%description
A minimal kbuild module and freestanding x86_64 EFI application.

%package pass
Summary:        Unmodified payload for the pesign compatibility fixture
Group:          Development/Tools/Other
BuildArch:      noarch

%description pass
An RPM that the pesign follow-up build must copy without repackaging.

%prep
%setup -c -T
cp -p %{SOURCE0} %{SOURCE1} %{SOURCE2} .

%build
make -C %{kbuild} M="$PWD" CC=gcc-13 modules
gcc-13 -ffreestanding -fno-pic -fno-pie -fno-stack-protector -fno-ident \
    -fno-asynchronous-unwind-tables -fshort-wchar -mno-red-zone \
    -maccumulate-outgoing-args -Os -c fixture-efi.c -o fixture-efi.o
ld -mi386pep --subsystem 10 --entry efi_main --enable-reloc-section \
    --no-insert-timestamp --strip-all -o fixture.efi fixture-efi.o

%install
install -D -m 644 fixture.ko %{buildroot}%{_prefix}/lib/obsr-pesign/fixture.ko
install -D -m 644 fixture.efi %{buildroot}%{_prefix}/lib/obsr-pesign/fixture.efi
install -D -m 644 %{SOURCE3} %{buildroot}%{_datadir}/obsr-pesign/pass.txt
export BRP_PESIGN_FILES='%{_prefix}/lib/obsr-pesign/fixture.ko %{_prefix}/lib/obsr-pesign/fixture.efi'
export BRP_PESIGN_COMPRESS_MODULE=xz
export BRP_PESIGN_PACKAGES='%{name}-%{version}-%{release}.x86_64.rpm'

%files
%dir %{_prefix}/lib/obsr-pesign
%{_prefix}/lib/obsr-pesign/fixture.ko
%{_prefix}/lib/obsr-pesign/fixture.efi

%files pass
%dir %{_datadir}/obsr-pesign
%{_datadir}/obsr-pesign/pass.txt
