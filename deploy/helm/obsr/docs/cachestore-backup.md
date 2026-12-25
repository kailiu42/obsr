# Yocto cachestore backup and restore

Back up `objects/<domain>/download/` for every domain on the cachestore
volume. Keep the full paths, file permissions, timestamps, and file contents
intact. The stored files are not plain downloads: each includes the metadata
needed to serve it. Do not archive staging files or the volume lock and
identity files. Skip `sstate`, `plan`, and `attribution`; regenerate them
through the build and planning workflows as needed.

Back up PostgreSQL separately using your normal database backup procedure.
The PR service values and hash equivalence bindings live in PostgreSQL, not
on the PVC. Restore the database as a whole so trust domain IDs and stored
records still match the on-disk object paths. Keep the Helm values and any
required Secrets in their usual secure backup systems, not in the downloads
archive.

## Back up

1. Quiesce the fetch supervisor and other writers. Scale the cachestore
   StatefulSet to zero and wait for its Pod to terminate. Do not let a
   reconciler scale it back up during maintenance. If backing up PostgreSQL
   and the PVC as a recovery pair, keep the relevant writers stopped until
   both backups are captured.
2. Attach the retained claim (`data-<statefulset>-0`) read-only to a trusted
   maintenance Pod. Mount it at `/data` and mount a separate protected
   backup destination at `/backup`. For example, inside that Pod with Bash,
   GNU `find` and GNU `tar`:

   ```bash
   set -o pipefail
   cd /data
   find objects -mindepth 2 -maxdepth 2 -type d -name download -print0 \
     | tar --create --file=/backup/downloads.tar --null --files-from=-
   ```

   If there is no `objects/` directory yet, there are no downloads to archive.
   Check the exit status and verify the resulting archive before
   removing the maintenance Pod. Record which PostgreSQL backup matches it.
3. Detach the maintenance Pod and scale the StatefulSet back to one.

## Restore

1. Keep all writers stopped and the cachestore at zero replicas. Restore
   PostgreSQL first if it was lost. If only the PVC was lost and the current
   database is intact, do not roll it back to recover cache entries.
2. Attach an empty replacement PVC at the expected claim name to a trusted
   maintenance Pod. Use the same `cachestore.shard` and preserve the original
   domain IDs. Extract the trusted download archive into the root of that
   claim, not into a second `objects/` directory:

   ```sh
   tar --extract --file=/backup/downloads.tar --directory=/data \
     --same-owner --same-permissions
   ```

   Check that the restored files are accessible to the cachestore user and
   keep the archive file timestamps. Do not write directly to a running
   cachestore volume or copy files into a live Pod.
3. Remove the maintenance Pod, scale back to one, and wait for the Pod to
   become Ready. Verify a known archived download using an authorized client
   before resuming writers. A missing `sstate` entry is a cache miss, not a
   change to recorded build state. Regenerate missing plan blobs rather than
   expecting the downloads archive to supply them. Download GC skips
   deletion when retained plan blobs needed for reference checks are
   missing.
