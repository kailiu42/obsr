Name: conditional-joins
%define osdep linux-tool \
# neededforbuild build-fallback
extra-tool
%ifos linux
%ifarch x86_64 i586
BuildRequires: %{osdep}
%elifarch aarch64
BuildRequires: arm-tool
%elif 0
BuildRequires: unreachable
%endif
%elifos hurd
BuildRequires: hurd-tool
%else
BuildRequires: generic-tool
%endif
