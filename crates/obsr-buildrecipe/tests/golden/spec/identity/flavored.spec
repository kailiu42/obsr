Name: @OBS_PACKAGE@-@BUILD_FLAVOR@
Epoch: %{demo_epoch}
Version: %{demo_version} trailing
Release: 7
DistTag: custom
Summary: Demo tools for Café visitors
URL: https://example.org/demo trailing
ExclusiveArch: x86_64 aarch64
ExcludeArch: ppc64le
Icon: main.gif
Icon: main.xpm
Source: %{name}-%{version}.tar.gz
#!BuildTarget: x86_64:demo-target
#!BuildConstraint: memory 2G
#!BCntSyncTag: demo-sync

%ifarch x86_64
BuildRequires: x86-tool
%elifarch aarch64
BuildRequires: arm-tool
%else
BuildRequires: other-tool
%endif

%description
Tools for %{name}.

Second paragraph.

%package devel
Version: 3.0
URL: https://example.org/demo/sdk
Icon: sdk.xpm
%description devel
Do not capture subpackage descriptions.

%package -n standalone
URL: https://example.org/demo/standalone
BuildRequires: sdk-tool
%prep
BuildRequires: beyond-preamble
