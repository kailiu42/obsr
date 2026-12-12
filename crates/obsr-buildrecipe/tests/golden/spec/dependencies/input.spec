Name: dependency-demo
BuildRequires: compiler => 3, (engine if driver), qualified [x86_64]
BuildRequires: project-dep [Example:Project], other-dep [!Example:Project]
BuildPrereq: prepare-tool = 2
BuildConflicts: bad-tool <= 4
#!BuildConflicts: bad-tool-extra
#!BuildIgnore: unwanted
#!BuildRequires: extra-tool
#!AlsoNative: both-tools
#!OnlyNative: native-tool
#!NativeBuild
#!NoUseForBuild
Requires(pre): prepare, /usr/bin/kept, /usr/bin/omitted
Requires(post): prepare, cleanup
Prereq: cleanup, /usr/bin/kept
