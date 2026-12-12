Name:good:ignored
Name: accepted
BuildArch: noarch
Summary: two words
ExclusiveArch:
Patch old-style: bundle.patch
Patch0: explicit.patch
Patch: incremented.patch
BuildRequires: lib => 2
BuildRequires: choice [!s390x,x86_64]
%prep
Patch2: beyond-preamble.patch
