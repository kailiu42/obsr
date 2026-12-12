%{load:macros.inc}
Name: %{package_name}
%include snippets/preamble.inc
%include /outside/build.inc
%include ../build.inc
%include _service:download:dependency.inc
%include missing.inc
Source0: replacement.tar.gz
%description
Loaded package.
%prep
Source5: too-late.tar.gz
