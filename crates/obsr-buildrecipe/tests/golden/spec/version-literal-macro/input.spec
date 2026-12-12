Name: version-literal-macro
Version: 263~rc3
BuildRequires: version-equality-%[v"ab" == v"cd"]
BuildRequires: version-order-%[v"~a" < v"-"]
%[v"" < v"1"]

%bcond report_standalone %[ v"%{version}" >= v"261.999" ]
%if %{with report_standalone}
%package standalone-report
%endif
