Name:           @PACKAGE@
Version:        1
Release:        0
Summary:        Disposable resource sizing probe
License:        MIT
Source0:        probe.sh
Source1:        probe.c
Source2:        race.mk
BuildRequires:  gcc
BuildRequires:  make

%description
Build resource sizing contract probe.

%prep
%setup -q -c -T

%build
cc -O2 -Wall -Wextra -Werror -o probe %{SOURCE1}
bash %{SOURCE0} @CASE@ %{SOURCE2} %{?_smp_mflags}

%install
install -Dm644 /dev/null %{buildroot}%{_datadir}/%{name}/built

%files
%{_datadir}/%{name}
