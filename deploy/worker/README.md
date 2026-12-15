# Run an OBSR worker with systemd

Use a dedicated Linux build host. The worker runs as root because obs-build
sets up an isolated build environment. Install `obsr-worker`, obs-build
(usually the `build` package on openSUSE), and the host tools for your
chosen backend. For KVM, enable host virtualization, make `/dev/kvm`
available, and install native QEMU and the filesystem tools for the
configured VM disk format. For `podman`, install rootful Podman and an OCI
runtime. Use `chroot` only for trusted builds on disposable hosts.

Provide a WorkerGateway URL, an OIDC client authorized for workers and
the HTTPS origins serving source inputs, binary inputs and result uploads.
For this deployment the worker only connects outbound on TCP 443 (plus
DNS); it does not accept inbound build traffic. A Gateway or Ingress
fronting storage must support **8 MiB PATCH request bodies** and
**long-running GET requests**. The WorkerGateway needs long-lived gRPC
streams over HTTP/2.

Install the binary and configuration, adjusting the binary's source
location to match your build or package:

```sh
sudo install -m 0755 target/release/obsr-worker /usr/bin/obsr-worker
sudo install -d -m 0755 /etc/obsr
sudo install -m 0644 deploy/worker/worker.example.yaml /etc/obsr/worker.yaml
sudo install -d -m 0700 /etc/obsr/secrets/oidc
sudo install -o root -g root -m 0600 /secure/path/client-secret \
  /etc/obsr/secrets/oidc/client-secret
sudoedit /etc/obsr/worker.yaml
```

Set a unique `worker.id` on each host and select the `worker.pool` registered
with the gateway. Keep secrets in separate files, never inline or in
environment variables. If a TLS endpoint uses a private CA, set its
`ca_file`. For client TLS, set the gateway's `cert_file` and `key_file` and/or
the storage `client_identity_file` (certificate chain and private key in one
PEM). Install private keys and the combined identity with mode `0600`.

```sh
sudo install -m 0644 deploy/worker/obsr-worker.service \
  /etc/systemd/system/obsr-worker.service
sudo systemctl daemon-reload
sudo systemctl enable --now obsr-worker
sudo journalctl -u obsr-worker -f
curl -fsS http://127.0.0.1:9464/readyz
```

Readiness indicates a live worker session. Use `/livez` for process
liveness and `/metrics` for monitoring; keep the listener private. The unit
validates the configuration before starting. Use `obsr-worker config schema`
for the full settings, and `systemctl stop obsr-worker` to drain. If you
increase the shutdown limits, set `TimeoutStopSec` in a systemd drop-in to
allow twice `worker.shutdown_grace` plus `build.kill_grace` and time for
final cleanup. If the gateway requires an upgrade, install the requested
worker version; the old version exits after draining. Keep only one
worker service on each build host.

For Kubernetes, see [the chart's worker settings](../helm/obsr/README.md#build-workers).

The OBSR worker image supports merged-`/usr` Debian builds with Podman for
both `.dsc` and `debian.control` sources. It lets Debian's maintainer scripts
merge the build root's directories inside the container and retains the
per-slot `/usr/src/packages` output after the container is removed. This
compatibility fix is applied only to the verified obs-build scripts in the
worker image; a separate systemd installation uses the host's obs-build.

To test this path, run `bash deploy/worker/test-podman-dsc.sh BUILDCONFIG
RPMLIST OBSR_SUPPORT_SOURCE_DIR` in a disposable x86_64 worker container
with nested Podman. Supply the canonical `Type: dsc` build config and
obs-build package list for the locked Bookworm root. Generate the
`obsr-support` source directory with
`crates/obsr-compat-qa/e2e/fixtures/debian/recipes/prepare.sh`. The test
builds the same source in two concurrent slots and checks the `.deb` in
each slot after container removal.
