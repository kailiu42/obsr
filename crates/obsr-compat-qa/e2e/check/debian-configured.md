# Debian configured builder control

Ordinary jobs use the actual OBSR worker or local `osc` path with no
`tools.debian` configuration. Pin the effective native job budget to 2.
The verifier requires `parallel=2` in `debian/rules`, `nocheck` exactly
when check is disabled, and no synthetic custom options. It does not
expect any particular inherited `DEB_BUILD_PROFILES` value.

The separate control exercises an explicitly configured **native builder
session**, not a project setting, worker assignment, or `osc` flag. It
reuses the ordinary enabled-pass source snapshot and dependency objects.
It sets the typed options `NOOPT` and `TERSE`, profiles `stage1` and
`pkg.obsr.probe`, and the same job cap in two independent Start requests
which set recipe checks on and off. Do not export these values into
the runner environment or inject them into `debian/rules`.

## Lab adapter boundary

The `builds-lab` `prepare-buildspec` operation prepares an isolated
direct native runner using the same pinned version, target architecture
and source snapshot as the ordinary passing attempt. Return
`{"seed":"/absolute/seed-directory"}`. The directory contains:

* `spec.pb`: the unframed binary `obsr.builder.v1.BuildSpec` for the
  ordinary passing build's inputs, with recipe checks enabled and
  `tools.debian` absent. Reuse the captured Start's `spec` bytes when its
  profile is usable with the direct runner. For a backend that has no
  direct pipe transport, retarget only trusted launch metadata for a
  disposable OCI runner; this is separate from the ordinary backend
  evidence. Use a budget that can actually run two jobs.
* `objects.raw`: the immutable object table referenced by `spec.pb`.
  Provide actual pinned Debian build dependencies and source archives;
  the helper checks the fixture source bytes in the object table against
  the ordinary passing checkout.
* `launch`: an executable that accepts the paths to the submitted
  `spec.pb` and the immutable object table. It starts the real pinned
  `obsr-builder-runner` in a fresh, isolated native container/Pod with
  the matching trusted profile, bootstrap and resource limits. The
  launcher may use the spec path for profile selection, but it must
  relay the framed stdin/stdout session unmodified. Use stderr for
  diagnostics, mount the object table read-only, keep egress disabled,
  and tear down the session and sandbox on failure or timeout. Do not
  use a terminal/TTY or call `dpkg-buildpackage` on the host in place
  of the runner.

The helper requires Python 3.11+, Python `protobuf`, `protoc` with
proto3 optional support, and `dpkg-deb`. It generates bindings from the
checked-in builder wire schema, verifies Start acceptance and the
runner's final artifact manifest, and extracts the probe from the actual
main `.deb`. Manual invocation on the disposable runner:

```sh
python3 debian-configured.py --seed "$seed" --source "$passing_checkout" \
  --output "$cell_dir/debian-configured" --arch "$arch"
```

The fresh output directory contains `evidence.json`, the passing
`.dsc` and its source archive, and `enabled/` and `disabled/`.
Each attempt contains its submitted spec, complete builder log,
main `.deb`, and extracted probe. Replay requires both distinct
accepted BuildSpecs, the same source as the ordinary passing attempt,
and successful packaging in both runs. The actual `debian/rules`
output must retain the requested options and profiles; only the
disabled run may add `nocheck` and skip the fixture check.
