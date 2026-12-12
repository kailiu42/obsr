Name: resolved
Version: 2.3
Release: 4
Summary: Resolvable build information fixture
License: MIT
%if 0%{?compat_enable_sdk}
BuildRequires: compat-choice
BuildRequires: compat-sdk
%else
BuildRequires: compat-absent
%endif

%description
Build dependencies are expanded from the compatibility repository.

%package tools
Summary: Compatibility fixture subpackage

%description tools
An additional subpackage for the build information fixture.

%files

%files tools
