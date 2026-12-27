Name:           @NAME@
Version:        1
Release:        0
Summary:        OBSR MCP diagnostic fixture
License:        GPL-2.0-or-later
Source0:        canary.sh
@DEPENDENCY@

%description
Disposable input for MCP build diagnosis.

%build
sh %{SOURCE0}
@BUILD@

%install
install -D -m 0644 %{SOURCE0} %{buildroot}%{_datadir}/%{name}/canary.sh

%files
%{_datadir}/%{name}/canary.sh
