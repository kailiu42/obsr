# obsr-solv-sys

Static build of the vendored libsolv and the only `unsafe` code in the
workspace. `obsr-solv` builds the Build Service (BSSolv) semantics on top of
it in safe Rust.

## Building

`build.rs` compiles `vendor/libsolv` (0.7.42 plus minimal patches in
`vendor/patches/`; see [`vendor/PROVENANCE`](vendor/PROVENANCE)) with the same options as
perl-BSSolv's bundled build, plus libsolv's own `qsort_r`. bindgen generates the
bindings at build time.

| Needed for | Debian/Ubuntu | openSUSE |
| --- | --- | --- |
| build | `cmake libclang-dev zlib1g-dev liblzma-dev libzstd-dev` and a C compiler | `cmake libclang13 zlib-devel xz-devel libzstd-devel` and a C compiler |
| runtime | `zlib1g liblzma5 libzstd1` | `libz1 liblzma5 libzstd1` |

`libclang13` alone does not ship clang's builtin headers (`stddef.h`), and
the BCI repositories have no `clang` package. In such an image (for example
`deploy/container/Containerfile`), point bindgen at GCC's headers:
`BINDGEN_EXTRA_CLANG_ARGS="-I$(gcc -print-file-name=include)"`.

`OBSR_SOLV_SANITIZE=address[,undefined]` adds the sanitizers to the C code;
use it with `RUSTFLAGS=-Zsanitizer=address` and `CC=clang` (see
`.github/workflows/solv.yml`). UBSan traps instead of reporting, because Rust
links no UBSan runtime. Two upstream idioms that are benign on x86-64 are
exempted for the vendored code only: unaligned loads in `md5.c` and a
callback cast in `repo_apk.c`.

## Safety invariants

- `Pool` owns the native pool. `Drop` frees it, and with it all
  repositories, package data, and provider indexes.
- `Pool` is `Send` but not `Sync`. libsolv has no thread affinity or
  writable global state, but lookups update native caches (relation
  providers, temporary string buffers).
- Repository, package, and dependency IDs are numbers checked against the
  live pool on every use (`obsr_repo`, `obsr_package`, `obsr_valid_dep` in
  `native.c`). A stale or foreign ID returns `None` or an error, never a
  dangling pointer. Removed IDs are not reused.
- Every operation that can move native storage takes `&mut Pool`: interning
  strings or relations, loading or importing repositories, adding or
  removing packages, and building the provider index. So the `&str`/`&[u8]`
  views and `Package<'pool>` handles borrowed from `&Pool` stay valid. A
  handle cannot outlive the pool or overlap a mutable pool borrow. The
  `compile_fail` doctests in `src/lib.rs` lock this in.
- Two lookups grow native caches through `&Pool`: relation providers
  (`whatprovidesdata`) and `pool_dep2str`/`testcase_dep2str`
  (temporary buffers). No view into those buffers is handed out. Results are
  copied before the next native call. Relation provider lookup does not
  intern strings, and no namespace callback is installed.
- Repositories are loaded with stubs off and paging disabled, so repodata
  strings do not move during shared lookups.
- libsolv calls `abort()` when allocation fails, matching Rust's behavior.
  No Rust callback is ever handed to C, so panics cannot unwind across the
  FFI boundary.

The nightly workflow runs Miri on Rust-side pointer conversions using
Rust-owned backing storage. Tests that call into libsolv are excluded from
Miri and run under ASan with both Rust and C code instrumented.

## Untrusted input

Package headers (rpm, deb, arch, apk) and dependency strings are fuzzed under
ASan/UBSan on every pull request. Fuzzing found two defects in libsolv 0.7.42's
package path:
- Its zstd reader (`solv_xfopen.c`, `zstdread`) loops forever on a stream that
  ends inside a frame, so a truncated `.pkg.tar.zst` hung `repo_add_arch_pkg`.
  The shim now walks the zstd frame headers (without decompressing) and rejects
  incomplete files first.
- `repo_add_rpm` (`ext/repo_rpmdb.c`) leaked `state.rpmhead` on early-return
  error paths after `headfromfp` allocated it (both `headfromfp` failure paths
  and main-header short-read/magic/bounds failures after a valid signature
  header). This is fixed by `vendor/patches/0001-rpm-header-cleanup.patch`.

Treat `.solv` bytes as a trusted cache that OBSR wrote itself. Fuzzing
libsolv's `repo_add_solv` found these defects on malformed input. The status is
for the vendored 0.7.42:

| Defect | Status |
| --- | --- |
| zero schemata: `schemata[0]` read from a 1-byte allocation | open in libsolv; rejected by the header check in `native.c` |
| zero ids: a `read_id` bound of 0 means "unbounded", so ids index past the id map | open in libsolv (`cc59a79` only guards its own `idmap[0]` write); rejected by the header check |
| zero keys: the same unbounded `read_id`; writing the repository back overflows `repowriter_write`'s keymap | open in libsolv; rejected by the header check |
| header counts far above the input size: multi-GiB up-front allocation, then `abort()` | open in libsolv; rejected by the header check |
| negative relation ids from `read_rel_id` pass the bounds check in `repo_integrate_rels_block` (`idmap[-1]`) | fixed in 0.7.42 (`a54f5b1`) |
| a shared string prefix longer than the previous string: overlapping `memcpy` while expanding strings | open in libsolv; rejected by a prefix check in `native.c` |
| schema data size far above the input size: up to 8 GiB reserved up front | **open** |
| compressed vertical pages: `unchecked_decompress_buf` reads out of bounds | **open** |
| corrupt nested arrays: out-of-bounds read in `repo_add_solv`, out-of-bounds write in `repowriter_write` when written back | **open** |

Only load `.solv` data in-process that OBSR wrote itself, such as the
repositories the repository store generates and the `:full.solv` the
scheduler fetches from it. `.solv` data from a remote OBS (interconnect,
download on demand) must be rebuilt from package headers or parsed in an
isolated process. The `solv_read` fuzz target runs for 60 seconds on every
pull request that touches the solver and for 10 minutes nightly, and a finding
fails either job. Both start without a corpus and raise libFuzzer's
single-allocation limit, so they are not expected to report the open defects above.
Fuzzing from valid `.solv` files finds them within minutes.
