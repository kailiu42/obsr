Name: compat-alt-a
Version: 1
Release: 1
Summary: Alternate provider for OBS compatibility tests
License: MIT
BuildArch: noarch
AutoReqProv: no
Provides: compat-choice

%description
The alternate provider of the synthetic compat-choice capability.

%install
install -d %{buildroot}/usr/share/%{name}
echo '%{name}' > %{buildroot}/usr/share/%{name}/fixture

%files
/usr/share/%{name}/fixture
