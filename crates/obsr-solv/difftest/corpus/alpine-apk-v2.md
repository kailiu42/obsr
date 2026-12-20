Alpine Linux v3.22, `main/x86_64`. These are unmodified APK v2 test inputs;
tests read their metadata, not their signatures for trust. Source directory:
<https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64/>.

| Artifact | SHA-256 (file) | OBS `hdrmd5` (`.PKGINFO`) |
| --- | --- | --- |
| `busybox-1.37.0-r24.apk` | `1c3138a1842c863c899d5d5a4b49aef813eae37ebbe94649f3382cde0fdd86c1` | `1a14a4e11916eec2f491772273b6c820` |
| `busybox-binsh-1.37.0-r24.apk` | `8ec24d6982d3c74bc27c45acb0fc89e402da5afcab51bb92afc6f2d2a30f5197` | `68da2315549125ed1316d027f55e8150` |
| `coreutils-9.7-r1.apk` | `f560dcf395e376abbfaf8fccd913d7260100975818c6cb9094832c13c75321c8` | `333651752fc9226a5c9996bcbc4e6086` |

Busybox and coreutils are native x86_64; busybox-binsh is `noarch` and has
`origin = busybox`. The hashes, names, architectures, versions, releases,
and origins agree with `Build::Apk::query`/`queryhdrmd5` from
`obs-build@a1d70618b41ab5bc2f31985ae20d9af106060745`. See
`oracle/Containerfile` in the parent directory for the libsolv and perl-BSSolv
pins.

The APKs retain their upstream licenses. Build recipes, source archive
locations and Alpine patches are in the referenced aports trees:

- [busybox and busybox-binsh (GPL-2.0-only)](https://gitlab.alpinelinux.org/alpine/aports/-/tree/e5808491252be4fa64843c0390813fd8d33edb40/main/busybox)
- [coreutils (GPL-3.0-or-later)](https://gitlab.alpinelinux.org/alpine/aports/-/tree/2abbae31ddb4265cfa2a71e0a8fe12edde904cf2/main/coreutils)
