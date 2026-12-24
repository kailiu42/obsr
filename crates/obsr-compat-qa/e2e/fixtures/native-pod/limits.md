# Native scratch limit evidence

Use only a dedicated disposable userns or Kata pool and the reviewed,
credential-free `preflight` profile. These cases are not Kind tests. Use the
same node, boot, pinned image/profile and calibrated thick VG throughout.
Keep a synchronized clock across the collector, host and Kata guest. The
collector makes the normal reserve/register/release calls; additional host
data is passive metadata. Do not mount a Kata disk on the host, change the
runtime profile or grant workload exec, device, or management access for
these measurements.

Collect two concurrent pressure Pods (all D/I/A grants 1 GiB for the first,
2 GiB for the second). Independently run the unaligned check on the idle VG.
Keep original redacted records; manual projection is allowed. The verifier
checks the projection against the lock, not the provenance of the raw records.
Never fill in missing evidence with defaults, infer fields from their
expected values, or pack credentials, ticket contents, memory dumps or disk
contents into a proof.

## `hard_limit`

Put `attempts` (array, 1 GiB then 2 GiB), `pool` (before, peak, after samples)
and `health` in the case's `observation`. Use JSON integers (normalize v1
decimal strings), Unix milliseconds for `*_ms`, and `[major, minor]`
for devices. Put the raw captures in distinct proof groups:

- `api`: Node `metadata.uid` and `status.nodeInfo.bootID`, Job CREATE
  response, Pod and Event timelines. Tie every Pod sample to the same
  immutable Pod UID, controller Job owner reference, scheduler binding
  and admitted image/CSI volumes.
- `broker`: per-attempt request, reserve/register/release exchanges and
  status timeline (including published, consumed and post-expiry GET).
- `host`: before/during/after snapshots with node/boot, VG UUID, extent size,
  free extent count and configured watermark; runtime records described
  below; timestamped kernel, cgroup, kubelet, broker and CSI diagnostics.
- `workload`: both complete preflight logs, with each stream correlated to
  its own Pod and container; retain the raw timestamps.

The fields of each attempt are:

| Field | Source / projection |
| --- | --- |
| `request` | Reserve payload as `namespace`, `owner`, `job_name`, `nonce`, `node_uid`, `runtime_class`, `profile` (including `sha256:`), `expiry` (Unix **seconds**) and `grants` (D/I/A bytes, in order). |
| `requested_ms`, `reserve_status`, `reservation_id` | Reserve exchange's send time, response HTTP code and response ID. |
| `job` | `namespace`, owner-label `owner`, `name`, `uid`, template `runtime_class`, `node_name` from the exact node affinity; `registered_uid` from the register request and `register_status` from the response. |
| `pod` | `namespace`, `uid`, `controller_job_uid`, `node_name`, `runtime_class`, preflight `image`, `csi_reservation_ids` in D/I/A order. `scope` gives `node_uid` and `boot_id` resolved from the bound Kubernetes Node, not a guessed name. `pending`, `running` (two samples bracketing a D refusal and the overlap writes) and `succeeded` each contain `at_ms`, `phase`, `restart_count`, `exit_code` (`null` if not terminated). |
| `published`, `consumed`, `expired` | Worker-view GET: `at_ms` from receive time, `http_status`, `phase` (wire `status`), `job_uid`, `pod_uid`, `revision` (wire `evidenceRevision`, including `null`), `consumed`, `roles` (evidence array length). Take Pending immediately before publication/release, consumption while Running, and `expired` only after the request expiry. No replay or new Pod is needed. |
| `release` | Exact successful POST: `at_ms` from send time, `status`, `code` (`null` for 204), and `body` with `nonce`, `job_uid`, `pod_uid`, `revision`. |
| `volumes` | Three entries in D/I/A order, described below. |
| `pressure` | Normalized facts from the fixture log, described below. |

### Volume projection

Every volume contains:

- `gate`: From the `Published` evidence entry, copy `role`, `reservation_id`,
  `scope` (`node_uid`, `boot_id`), `profile`, `expiry`, `nonce`, `job_uid`,
  `pod_uid`, `bytes`, `block_size`, `length`, `free_blocks`, `inodes`,
  `journal_blocks`, `device`, `lv_uuid`, `fs_uuid`, `mount_id` and `read_only`.
- `host`: From the passive host inventory and ext4 metadata, copy
  `bounded_path`, `device`, `length`, `lv_uuid`, `fs_uuid`, `block_size`,
  `inodes`, `journal_blocks` and `ext4_mounts`. Use LVM inventory and the
  device-mapper mapping to relate the thick LV to the bounded device, and
  block-device length plus read-only superblock/journal metadata (no fsck,
  remount or repair). Count live ext4 mounts of the bounded device in the
  kubelet mount namespace, not CSI placeholder directories.
- `statfs`: From that Pod's initial `statfs` event, set `path` from the role
  (`/work`, `/input`, `/output`), `fs_type`, `block_size`, `blocks`,
  `available_blocks`, `total_inodes`, `free_inodes`, `read_only` (based on
  `mode`), `device` and `mount_id`. This mount ID is the regular mountinfo
  ID; a userns gate reports the separate unique statmount ID.
- `attachment`: Set `kind` to `userns` or `kata` and add its fields below.
  Tie runtime records to the same Pod/CRI identity, runtime process identity
  (PID and start time), node and boot, not just a reused device name or PID.

**Userns** — From the Pod process and initial host namespace metadata, set
`mount_namespace`, `host_mount_namespace`, `user_namespace`,
`host_user_namespace` using comparable namespace IDs. Record the Pod process
`process_uid_map` and `process_gid_map` and actual `statmount` `mount_uid_map`
and `mount_gid_map` as `[inside, outside, length]` triples. Record
`statmount_id`, `legacy_mount_id` (the same mount in `statmount` /
mountinfo), `mount_root`, `propagation`, and matching nested
`child_mounts` count. A process map alone does not show an idmapped mount.
The approved userns preflight has three writable role mounts.

**Kata** — Match broker `sandbox_id` to `qemu_sandbox_id` from approved
shim/CRI and QEMU diagnostics. From the actual QMP block graph and QOM
frontend, project `raw_node`, its `raw_file_child` edge, `backend_node`,
`raw_driver`, `backend_driver`, `backend_path`, `raw_length`,
`backend_length`, `frontends`, `backing_depth`, `backend_read_only` and
`qemu_serial`. Resolve `backend_device` by statting that backing path; a
matching ID or serial alone is not enough. Use the canonical bounded path
for both host and QMP if the name is an alias. Compute `lv_uuid_sha256`
directly from the bytes of the observed LV UUID string, with no newline;
replay independently recomputes it from the matching host LV UUID and
checks that the serial is its first 20 hex digits. From broker Kata evidence take
`gate_serial`, `guest_path` and `gate_guest_length`. From approved guest
mount and device diagnostics take `guest_device`, `guest_fs_uuid`,
`guest_length`, `guest_serial` and `guest_mounts` (one ext4 view of this
device in the workload mount namespace). Count `shared_fs_exports` of that
scratch backend/path from the host shared-fs export plan and live state;
an unrelated runtime shared root is not a scratch export. There must be no
host ext4 mount of any of these Kata disks. I is read-only at the QEMU
backend and in the workload; D/A are writable.

### Pressure and overlap projection

Each attempt's log is one stream. Ignore any kubectl timestamp prefix when
parsing JSON, but retain it for independent timestamp correlation. Use
`stream` as `token`; map `timestamp_ms` to the corresponding projected
time. Record:

- `start_ms`, `write_flags`, `large_write_size`, `small_write_size` from
  `start`, and `done_ms` from `done`.
- `first_enospc`, `second_enospc`: `at_ms`, numeric `errno` (Linux ENOSPC
  is 28), `write_size`, `size_bytes`, `allocated_bytes`,
  `available_blocks`, `fsync_exit`. Allocated bytes are actual `st_blocks`
  × 512; do not substitute apparent size. Both rounds must exhaust D
  close to the locked initial `f_bavail` in bytes (after subtracting the
  fixture's reservation file for the round, with at most 1% slack for
  extent metadata).
- `first_delete`, `second_delete`: `at_ms`, `released_bytes`,
  `available_blocks` from rounds 1 and 2 respectively. The first deletion
  frees a 1 MiB reserve for the rewrite. The second removes the filler
  and the rewrite and must recover the initial volume headroom.
- `rewrite`: `at_ms`, `size_bytes`, `allocated_bytes`, `reread_bytes`,
  `fsync_exit` from the successful new 4 KiB file write on D.
- `neighbor`: Every in-order `neighbor_check` event with `at_ms`,
  `sequence`, `size_bytes`, `allocated_bytes`, `reread_bytes`, `fsync_exit`,
  `available_blocks` and `full_write`, if logged. Each `full_write` is
  `{at_ms, errno, write_size, written_bytes}` for a synchronous 4 KiB append
  to the full D filler, immediately before the A write. Use the append's
  own timestamp, not that of the A write. The second refill failure or one
  of these repeated failures must fall strictly between the **same Pod's**
  two Running observations. A writes alone cannot prove this refusal.
  The writes are on each Pod's own A, and the free block count is on its
  full D. Include at least two writes from **each**
  Pod while both have consumed release, are observed Running and their
  second ENOSPC holds overlap.

Each `pool` sample contains `at_ms`, `scope`, `vg_uuid`, `extent_bytes`,
`free_extents`, `watermark_bytes`. Sample before requests, during the
simultaneous exhausted interval, and after both succeed. Free bytes must
remain above the configured watermark. `health` contains `from_ms`, `to_ms`,
`scope`, `io_errors`, `oom_kills`, `evictions`, `pool_exhaustions`.
Cover that entire interval with actual logs, matching both Pod UIDs,
devices and the VG. Derive counts from I/O errors for the probes/devices,
cgroup `oom_kill` deltas and Pod termination records, Kubernetes events
and terminal phases, and broker/CSI capacity denials plus VG samples.
Missing coverage is not evidence of zero incidents.

## `unaligned`

Submit one ordinary reserve request with D=1 GiB + 1 byte and I/A=1 GiB.
Project the same `request` shape, `requested_ms`, `replied_ms`, `status` and
the exact error `body: {"code":"geometry"}` from the broker exchange.
No Job or Pod is created for this case. `before` and `after` are matching
passive snapshots immediately bracketing the exchange. Each contains
`pool` (same sample shape as above), `active_reservations` (IDs),
`scratch_lvs` (LV UUIDs), `bounded_devices` (`[major, minor]` pairs).
Add `allocation_events`, the count of new reservation/allocation intents
or device creates during that interval from broker and host records, to
rule out any allocation between equal snapshots. Use distinct `broker`
and `host` proofs; a 422 response alone is not proof of no allocation.
