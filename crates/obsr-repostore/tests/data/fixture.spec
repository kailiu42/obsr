Name:           obsr-repostore-fixture
Version:        %{fixture_version}
Release:        1
Summary:        Repository importer test package
License:        GPL-2.0-or-later
BuildArch:      noarch
Provides:       obsr-fixture-virtual = %{version}
Requires:       obsr-fixture-dependency >= 1

%description
Minimal RPM used to exercise dependency metadata extraction and :full updates.

%install
mkdir -p "%{buildroot}%{_datadir}/%{name}"
echo "%{version}" > "%{buildroot}%{_datadir}/%{name}/version"

%files
%{_datadir}/%{name}/version
