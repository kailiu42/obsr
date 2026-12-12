# Buildinfo RPM fixtures

The adjacent specs were written for this suite. They use no external sources
and package only one marker file each. The two alternate packages provide the
same `compat-choice` capability; `compat-devel` has an intentionally missing
requirement that the scenario excludes with `Ignore`. These are dependency
solver inputs, not packages to install on a system.

From the repository root, run
`crates/obsr-compat-qa/scripts/build-fixture-rpms.sh` to regenerate these RPMs.
Pass a directory as the first argument to build a separate copy for comparison.
The script requires a local Docker engine (or `OBSR_COMPAT_ENGINE`), `curl`,
and `sha256sum`. It runs `rpmbuild` 4.20.1 in this Linux/amd64 container:

```text
registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
```

The script verifies the SHA-256 digests of the exact Leap 16.0 toolchain RPMs
before entering the offline build container. The package format, build host,
and compression are fixed. `SOURCE_DATE_EPOCH=1704067200` sets the build time
and clamps payload timestamps. The fixtures are unsigned.

```text
29f601ce0a6aaba8a70721ee18d6849ee7bf75f2d99269a188c71a767705042d  compat-alt-a-1-1.noarch.rpm
e2adc6bba8646b26c42f12126e9099edc4d30869cbf22907c211f02e8ed8585e  compat-alt-b-1-1.noarch.rpm
aa62fab8284aa4fd05f0055357a83f7a92fd15db88dd8993d00e4a1269430217  compat-devel-1-1.noarch.rpm
a3425d522c4c8af7058b3446a30567ae0d47962879cd365d89d50045f48c0450  compat-filesystem-1-1.noarch.rpm
d43bd1283b332255d771eb5670ddb86e51c79c3e4ff159054556450285d7f105  compat-libc-1-1.noarch.rpm
ba19c3de03c577f60df1d6bbb73bdc415438d5f002de91830860be3de4d953a2  compat-rpm-tools-1-1.noarch.rpm
9d9ad9bbb539f06df4f838f36ff5a409b05e95312e0f324a83a2f830ee09c821  compat-shell-1-1.noarch.rpm
```
