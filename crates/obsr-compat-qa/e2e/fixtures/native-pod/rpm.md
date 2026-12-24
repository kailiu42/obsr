# Native Pod RPM capability fixture

Use only an authorized disposable Userns or Kata pool and an independently
reviewed, offline x86_64 RPM toolchain image. Do not run the install or the
launcher on a host filesystem, use an unreviewed container, change runtime
admission, or add capabilities to make the check pass. The RPM has no scripts
or triggers. Its two static ELFs are byte-identical and only read and print
selected lines of `/proc/self/status`; neither calls `chown` or uses a capability.

## Lock, build and return

1. Before the run, hash the exact bytes of `obsr-native-pod-caps.spec` and use
   the bare lowercase SHA-256 as `fixture_sha256`. In a clean offline RPM tool
   environment with the approved image and pinned RPM macros, compiler, static
   glibc and package snapshot, run a bootstrap build:

   ```sh
   # TOP is a new absolute directory inside the disposable build environment.
   export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1704067200
   umask 022
   rpmbuild --define "_topdir $TOP" -bb /fixture/obsr-native-pod-caps.spec
   sha256sum /fixture/obsr-native-pod-caps.spec \
     "$TOP/RPMS/x86_64/obsr-native-pod-caps-1-1.x86_64.rpm"
   ```

   Pin the output digest as `rpm_sha256` in **both** live backend locks. Use the
   same reviewed toolchain and macros in the two offline native builds. Do not
   sign or otherwise rewrite the artifact between build and comparison. Use a
   disposable project/repository configured to return the unmodified build
   output through the normal gateway path.
2. Submit the locked spec via the normal native worker flow, separately for
   Userns and Kata, using the `worker_profile` and `worker_image` pins. Capture
   API/Node/runtime selection, the offline build environment and build log,
   and the exact spec and newly built RPM hashes. After this Job finishes
   successfully, fetch its new RPM via the normal gateway. Record a separate
   gateway transcript identifying that build Job and Pod and `sha256sum` of
   the returned file. Keep the returned file at `WORK/cases/rpm_caps/artifact.rpm`
   in each backend work directory for direct replay. Keep each per-run
   transcript as a raw capture, not the shared bootstrap RPM bytes. The
   bootstrap, worker output and returned bytes must all match the pre-run lock.

## Install and inspect

Use a second approved native Job on the same locked Node and boot with a
fresh reservation, Pod, and D/I/A filesystems. Pin the independently reviewed
inspector command shape and image in `rpm_inspector_profile` and
`rpm_inspector_image` before the run. Deliver the retrieved RPM through the
approved fetch/staging path as the inspector's read-only input, not as a
pre-baked file in the inspector image. The inspector's offline install/exec
container must not have fetch or transfer credentials. Capture API identity and
the actual reservation and D/I/A mounts of both the native build and inspector.
Use a fresh private empty install root on the inspector's D. Verify the root has
zero entries *before* running RPM or staging any control files. With only the
existing namespace-local setup permissions, install the **returned** RPM
without executing package code:

```sh
# ROOT is the fresh private install root, RPM is the returned artifact.
find "$ROOT" -mindepth 1 -maxdepth 1 -print
sha256sum "$RPM"
rpm -qp --filecaps "$RPM"
rpm --root "$ROOT" -i --nodeps --noscripts --notriggers --noplugins "$RPM"
rpm --root "$ROOT" -q obsr-native-pod-caps
```

Capture the exit statuses, reported NEVRA, and each installed regular file's
numeric mode, UID/GID, and ELF digest. Capture raw xattr bytes and decoded
`getcap -n` output in the install namespace for both payloads, e.g. for the
capped payload:

```sh
f="$ROOT/usr/bin/obsr-native-pod-capped"
stat -c '%F %a %u %g' "$f"
sha256sum "$f"
# Write raw bytes first: a failed read must not be mistaken for an empty value.
getfattr --only-values -n security.capability -- "$f" > "$CAPTURE"
od -An -v -tx1 "$CAPTURE" | tr -d ' \n'; printf '\n'
getcap -n "$f"
```

The control must return xattr absent (`ENODATA`) and an empty successful
`getcap` result. Inspection failures, `nosuid` mounts, and xattr-only matches
without the exec results below are not passes.

Collect the install process's UID-0 mapping and re-read the **same idmapped
file** via the authorized trusted ancestor observer on Userns (read-only;
do not create or remount it). Take the map and xattr in the same observer
user namespace. The namespace-local view is v2, with implicit root ID 0;
the ancestor view is v3 with the nonzero root ID from the observed UID map.
For Kata, both install and independent observer views are **inside the guest**
and use v2 with implicit guest root ID 0; do not inspect a host staging file
instead. Verify little-endian raw fields as well as `getcap -n`.

## Exec controls

Compile `rpm-launch.c` separately in trusted offline tooling with
`gcc -std=c11 -O2 -Wall -Wextra -Werror -static -o rpm-launch rpm-launch.c`. This
launcher is not a package payload. After the install, stage its reviewed
binary in the disposable root without a file capability or set-ID bit. Use
the trusted runtime entrypoint to give it that root and the private,
read-only procfs; do not bind the host procfs. Use the existing
namespace-local setup capabilities and inherited `NoNewPrivs=1` and
`Seccomp=2`, just as for the native worker's preflight. No new privileges
are needed or authorized. The launcher drops IDs to 65534, empties
supplementary groups, zeros effective/inheritable/ambient sets, and restricts
the already-held permitted set. It does not change the bounding set.

For each launch record the target ELF digest and local-view xattr, launcher
stderr (pre-exec status), payload stdout (post-exec status), and exit status:

| Launcher argument | Target | Parent `CapPrm` | Child `CapPrm` | Child `CapEff` |
| --- | --- | ---: | ---: | ---: |
| `capped` | capped | `1` | `1` | `1` |
| `control` | uncapped | `1` | `0` | `0` |
| `empty` | capped, same xattr | `0` | `0` | `0` |

Parent `CapEff` is zero in all cases. The only permitted bit that can become
effective is `CAP_CHOWN` already present in the parent. Record all results
without modifying either RPM payload between launches; failure to execute does
not count as a zero-capability observation.

## `rpm_caps` observation

Project the raw API, host/guest observer, worker, workload and gateway
captures into `sealed.json`'s `observation`:

- `bootstrap`, `build`: each `{ offline, exit_code, spec_sha256, rpm_sha256 }`.
  Establish `offline` from the recorded execution environment, not merely a
  successful exit.
- `build_job`, `install_job`: each `{ run_id, namespace, runtime_class, node_uid,
  boot_id, profile, image, job_uid, pod_uid, pod_owner_job_uid, reservation_id,
  started_ms, finished_ms, mounts }`. Take `profile` from the actual reservation
  and `image` from the effective workload. Tie the host reservation and
  mount identities to those same API Job/Pod UIDs. `mounts` maps `D`, `I`, and `A`
  to `{ path, fs_type, read_only, lv_uuid, fs_uuid, mount_id, device }` for the
  active build or install/exec phase. Use the live ext4 UUID, mount ID, and
  workload-visible device as a `[major, minor]` array; on Kata these are guest
  observations linked to the host reservation's LV.
- `returned`: `{ rpm_sha256, build_job_uid, build_pod_uid, retrieved_ms }` from
  the gateway capture tied to the build. Use a common UTC millisecond
  collector clock for the build, retrieval, and install windows.
- `install`: `{ offline, exit_code, rpm_sha256, root_entries_before,
  installed_nevra, observer_uid_map_root, observer_xattr, capped, control }`.
  Each installed file is `{ sha256, mode, uid, gid, xattr }`; encode mode as
  integer `493` for `0755`. Each xattr observation is `{ raw_hex, getcap }`, with
  lowercase hex (no prefix) and the decoded `getcap -n` text without the file
  path (`cap_chown=ep`, optionally followed by ` [rootid=N]`). Use `null`
  for both fields only if the raw capture establishes the attribute is absent.
- `capped_existing_permitted`, `uncapped_existing_permitted`,
  `capped_empty_permitted`: each `{ exit_code, elf_sha256, target_xattr, before,
  after }`. Both status objects use `{ uid, gid, groups, no_new_privs, seccomp,
  cap_inh, cap_prm, cap_eff, cap_bnd, cap_amb }`. Encode `Uid` and `Gid` as
  four-element numeric arrays, `Groups` as an array, and parse each `/proc`
  capability mask as an unsigned hexadecimal value into a JSON integer.

Replay checks the returned RPM against the locked digest and queries its
header without installing or executing it. It requires `cap_chown=ep` on
`/usr/bin/obsr-native-pod-capped` and an empty capability declaration on
`/usr/bin/obsr-native-pod-control`, with no other files. It also checks the
consistency of this projection; it does not authenticate the collectors or
prove that text was collected from the claimed file or process.
