# Build the native KVM runner

For a production installation, use the architecture-matched
`obsr-native-runner` archive from the
[official release](../../../deploy/release/README.md). Verify the
checksums and provenance before unpacking. Install the CPIO overlay with a
same-directory atomic rename, and provision the dedicated guest kernel and
initrd from `kernel-obs-build` separately.

From an OBSR checkout on a native Linux host with Docker or Podman:

```sh
./crates/obsr-guest-agent/bundle/build.sh --arch x86_64 --out dist
```

On a native Arm64 host, pass `--arch aarch64`. Use a new output directory.
You do not need KVM, a signing key, a host kernel or initrd, or an existing
guest filesystem. Use a clean checkout for a release build.

The build fetches inputs in a digest-pinned container, verifies the locked
Leap RPMs against pinned signing keys, and assembles the runner with the
network disabled. It probes RPM database initialization and querying in a
disposable copy of the final tooling tree. No privileged container or host
filesystem mount is needed.

| File | Purpose |
| --- | --- |
| `native-runner.cpio` | Uncompressed newc overlay for the selected architecture |
| `NOTICE` and `licenses/` | License notices and texts |
| `packages.json` | RPM versions, architectures, origins, and SHA-256 digests |
| `sources.json` | Corresponding sources for OBSR, the toolchain, Cargo dependencies, and Leap RPMs |

Use a trusted package or configuration management channel to verify the
release and install the overlay at `/usr/lib/obsr/native-runner.cpio` as
`root:root` with mode `0644` (parent directory `0755`). The matching worker
loader supplies the kernel and base initrd separately; neither is included
in this output. The previous signed runner/fallback directories are not
produced by this command.

To verify reproducibility on either supported architecture, build twice
from the same checkout into separate directories and compare:

```sh
for out in dist-1 dist-2; do
    ./crates/obsr-guest-agent/bundle/build.sh --arch "$(uname -m)" --out "$out" || exit 1
done
diff -r dist-1 dist-2
sha256sum dist-{1,2}/native-runner.cpio
```
