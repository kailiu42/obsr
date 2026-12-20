Name: obsr-e2e-p2-marker
Version: 1.0
Release: 1
Summary: OBSR source-service RPM marker
License: MIT
BuildArch: noarch
Source0: _service:extract_file:payload.txt

%description
An RPM whose installed marker records the source-service output and generation.

%prep

%build

%install
install -d %{buildroot}%{_datadir}/%{name}
printf 'generation %%s\n' '%{version}' > %{buildroot}%{_datadir}/%{name}/marker.txt
cat '%{SOURCE0}' >> %{buildroot}%{_datadir}/%{name}/marker.txt

%files
%{_datadir}/%{name}/marker.txt
