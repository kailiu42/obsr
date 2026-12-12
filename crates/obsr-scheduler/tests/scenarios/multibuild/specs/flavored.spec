Name: flavored
Version: 1
Release: 1

%if "@BUILD_FLAVOR@" == "extra"
BuildRequires: flavor-absent
%endif
