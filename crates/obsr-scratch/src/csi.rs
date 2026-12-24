//! Kubelet CSI and registration transports for inline ephemeral scratch volumes.

use std::collections::HashMap;
use std::fs::{self, File, Metadata, TryLockError};
use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio_stream::{Stream, StreamExt, wrappers::UnixListenerStream};
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use crate::protocol::{Error, Id, Role};

mod wire {
    tonic::include_proto!("csi.v1");
}

mod registration {
    tonic::include_proto!("pluginregistration");
}

/// Name advertised to kubelet and accepted in inline Pod volume sources.
pub const DRIVER_NAME: &str = "scratch.obsr.build";

const REGISTRATION_SOCKET_NAME: &str = "scratch.obsr.build-reg.sock";
const MAX_REQUEST: usize = 16 * 1024;
const KUBELET_VOLUME_PLUGIN: &str = "kubernetes.io~csi";
const POD_NAME: &str = "csi.storage.k8s.io/pod.name";
const POD_NAMESPACE: &str = "csi.storage.k8s.io/pod.namespace";
const POD_UID: &str = "csi.storage.k8s.io/pod.uid";
const SERVICE_ACCOUNT: &str = "csi.storage.k8s.io/serviceAccount.name";
const EPHEMERAL: &str = "csi.storage.k8s.io/ephemeral";

/// Kubelet's publish-time Pod identity claims; the backend must verify them.
#[derive(Debug)]
pub struct PodInfo {
    /// Pod name.
    pub name: String,
    /// Pod namespace.
    pub namespace: String,
    /// Pod UID as assigned by the API server.
    pub uid: String,
    /// Pod service account name.
    pub service_account: String,
}

/// A syntactically verified publish call, not yet authorized against Kubernetes.
#[derive(Debug)]
pub struct Publish {
    /// Kubelet's opaque handle, verified against the target Pod and volume name.
    pub volume_id: String,
    /// Exact kubelet mount target; the backend must verify filesystem ownership.
    pub target_path: PathBuf,
    /// Identity supplied by kubelet's `podInfoOnMount`.
    pub pod: PodInfo,
    /// Inline volume name in the Pod spec.
    pub volume_name: String,
    /// Reservation requested by the volume source.
    pub reservation_id: Id,
    /// Scratch role requested by the volume source.
    pub role: Role,
    /// Volume-level read-only flag; only writable volumes are supported.
    pub read_only: bool,
    /// Requested filesystem, constrained to `ext4`.
    pub fs_type: String,
}

/// A syntactically verified unpublish call; it carries no Pod context.
#[derive(Debug)]
pub struct Unpublish {
    /// Kubelet's opaque handle, verified against the target Pod and volume name.
    pub volume_id: String,
    /// Exact kubelet mount target; the backend must verify its stored binding.
    pub target_path: PathBuf,
    /// Pod UID encoded in the target.
    pub pod_uid: String,
    /// Inline volume name encoded in the target.
    pub volume_name: String,
}

/// Authorization and lifecycle operations for the privileged CSI node service.
#[tonic::async_trait]
pub trait CsiBackend: Send + Sync + 'static {
    /// Re-read the live Pod, owning Job, and Node; verify and bind the reservation
    /// before idempotently publishing the volume. Do not trust CSI context alone.
    async fn publish(&self, request: Publish) -> Result<(), Error>;

    /// Check the stored binding and idempotently unpublish only that target,
    /// including after the Pod has been deleted.
    async fn unpublish(&self, request: Unpublish) -> Result<(), Error>;
}

/// Local bind paths and the location at which kubelet connects to the driver.
#[derive(Debug)]
pub struct Config {
    /// Fixed CSI name; must equal [`DRIVER_NAME`].
    pub driver_name: String,
    /// Stable identity of this node, advertised through `NodeGetInfo`.
    pub node_id: String,
    /// Kubelet root as used in kubelet's mount target paths.
    pub kubelet_root: PathBuf,
    /// Driver socket path in this process's mount namespace.
    pub driver_socket: PathBuf,
    /// Socket under the kubelet plugin registry, in this process's namespace.
    pub registration_socket: PathBuf,
    /// Driver socket path in kubelet's mount namespace, advertised by the registrar.
    pub kubelet_endpoint: PathBuf,
}

/// Serve CSI and kubelet registration over separate root-only Unix sockets.
///
/// The socket parents must already exist. Shutdown first removes the registrar
/// socket, then drains both gRPC services. An existing live socket is never
/// replaced, and only a stale root-owned socket is removed on startup.
///
/// # Errors
///
/// Returns an error for invalid configuration, insecure or occupied socket paths,
/// or a gRPC server failure.
pub async fn serve(
    config: Config,
    backend: impl CsiBackend,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let root = absolute_path(&config.kubelet_root)?;
    let endpoint = absolute_path(&config.kubelet_endpoint)?;
    let driver_parent = socket_parent(&config.driver_socket)?;
    let registration_parent = socket_parent(&config.registration_socket)?;
    if config.driver_name != DRIVER_NAME
        || config.node_id.is_empty()
        || config.node_id.len() > 256
        || config.driver_socket == config.registration_socket
        || config
            .registration_socket
            .file_name()
            .and_then(|name| name.to_str())
            != Some(REGISTRATION_SOCKET_NAME)
    {
        return Err(invalid_input("invalid CSI node or socket configuration").into());
    }

    // Lock existing directories, never a name which could itself need stale
    // socket cleanup. A replacement process can't race the startup stale check
    // or cleanup in the same directory.
    let _driver_lock = lock_directory(driver_parent)?;
    let _registrar_lock = if registration_parent == driver_parent {
        None
    } else {
        Some(lock_directory(registration_parent)?)
    };
    let (driver, _driver_path) = bind_socket(&config.driver_socket).await?;
    let (registrar, registration_path) = bind_socket(&config.registration_socket).await?;

    let node_service = wire::node_server::NodeServer::new(Node {
        backend,
        node_id: config.node_id,
        kubelet_root: root.to_owned(),
    })
    .max_decoding_message_size(MAX_REQUEST);
    let identity =
        wire::identity_server::IdentityServer::new(Identity).max_decoding_message_size(MAX_REQUEST);
    let (registration_rejected, mut rejection) = watch::channel(());
    let registration_service =
        registration::registration_server::RegistrationServer::new(Registrar {
            endpoint: endpoint.to_owned(),
            rejected: registration_rejected,
        })
        .max_decoding_message_size(MAX_REQUEST);

    let (stop, node_stop) = watch::channel(());
    let registration_stop = node_stop.clone();
    let servers = async {
        tokio::try_join!(
            Server::builder()
                .add_service(identity)
                .add_service(node_service)
                .serve_with_incoming_shutdown(root_connections(driver), stopped(node_stop)),
            Server::builder()
                .add_service(registration_service)
                .serve_with_incoming_shutdown(
                    root_connections(registrar),
                    stopped(registration_stop),
                )
        )?;
        Ok::<_, tonic::transport::Error>(())
    };
    tokio::pin!(servers);
    let rejected = tokio::select! {
        result = &mut servers => return result.map_err(Into::into),
        () = shutdown => false,
        result = rejection.changed() => result.is_ok(),
    };
    drop(registration_path);
    stop.send_replace(());
    servers.await?;
    if rejected {
        return Err(io::Error::other("kubelet rejected CSI plugin registration").into());
    }
    Ok(())
}

async fn stopped(mut stop: watch::Receiver<()>) {
    let _ = stop.changed().await;
}

struct Identity;

#[tonic::async_trait]
impl wire::identity_server::Identity for Identity {
    async fn get_plugin_info(
        &self,
        _: Request<wire::GetPluginInfoRequest>,
    ) -> Result<Response<wire::GetPluginInfoResponse>, Status> {
        Ok(Response::new(wire::GetPluginInfoResponse {
            name: DRIVER_NAME.to_owned(),
            vendor_version: env!("CARGO_PKG_VERSION").to_owned(),
            manifest: HashMap::new(),
        }))
    }

    async fn get_plugin_capabilities(
        &self,
        _: Request<wire::GetPluginCapabilitiesRequest>,
    ) -> Result<Response<wire::GetPluginCapabilitiesResponse>, Status> {
        Ok(Response::new(wire::GetPluginCapabilitiesResponse::default()))
    }

    async fn probe(
        &self,
        _: Request<wire::ProbeRequest>,
    ) -> Result<Response<wire::ProbeResponse>, Status> {
        Ok(Response::new(wire::ProbeResponse { ready: Some(true) }))
    }
}

struct Node<B> {
    backend: B,
    node_id: String,
    kubelet_root: String,
}

#[tonic::async_trait]
impl<B: CsiBackend> wire::node_server::Node for Node<B> {
    async fn node_publish_volume(
        &self,
        request: Request<wire::NodePublishVolumeRequest>,
    ) -> Result<Response<wire::NodePublishVolumeResponse>, Status> {
        let publish = parse_publish(request.into_inner(), &self.kubelet_root).map_err(status)?;
        self.backend.publish(publish).await.map_err(status)?;
        Ok(Response::new(wire::NodePublishVolumeResponse {}))
    }

    async fn node_unpublish_volume(
        &self,
        request: Request<wire::NodeUnpublishVolumeRequest>,
    ) -> Result<Response<wire::NodeUnpublishVolumeResponse>, Status> {
        let unpublish =
            parse_unpublish(request.into_inner(), &self.kubelet_root).map_err(status)?;
        self.backend.unpublish(unpublish).await.map_err(status)?;
        Ok(Response::new(wire::NodeUnpublishVolumeResponse {}))
    }

    async fn node_get_capabilities(
        &self,
        _: Request<wire::NodeGetCapabilitiesRequest>,
    ) -> Result<Response<wire::NodeGetCapabilitiesResponse>, Status> {
        Ok(Response::new(wire::NodeGetCapabilitiesResponse::default()))
    }

    async fn node_get_info(
        &self,
        _: Request<wire::NodeGetInfoRequest>,
    ) -> Result<Response<wire::NodeGetInfoResponse>, Status> {
        Ok(Response::new(wire::NodeGetInfoResponse {
            node_id: self.node_id.clone(),
            max_volumes_per_node: 0,
            accessible_topology: None,
        }))
    }
}

struct Registrar {
    endpoint: String,
    rejected: watch::Sender<()>,
}

#[tonic::async_trait]
impl registration::registration_server::Registration for Registrar {
    async fn get_info(
        &self,
        _: Request<registration::InfoRequest>,
    ) -> Result<Response<registration::PluginInfo>, Status> {
        Ok(Response::new(registration::PluginInfo {
            r#type: "CSIPlugin".to_owned(),
            name: DRIVER_NAME.to_owned(),
            endpoint: self.endpoint.clone(),
            supported_versions: vec!["1.0.0".to_owned()],
        }))
    }

    async fn notify_registration_status(
        &self,
        request: Request<registration::RegistrationStatus>,
    ) -> Result<Response<registration::RegistrationStatusResponse>, Status> {
        if !request.into_inner().plugin_registered {
            // Kubelet can have cached the socket before observing registration
            // fail; restart with a new socket event rather than staying wedged.
            self.rejected.send_replace(());
            return Err(Status::failed_precondition(
                "kubelet did not register the CSI driver",
            ));
        }
        Ok(Response::new(registration::RegistrationStatusResponse {}))
    }
}

fn parse_publish(mut rpc: wire::NodePublishVolumeRequest, root: &str) -> Result<Publish, Error> {
    use wire::volume_capability::{AccessType, access_mode::Mode};

    if rpc.readonly
        || !rpc.staging_target_path.is_empty()
        || !rpc.publish_context.is_empty()
        || !rpc.secrets.is_empty()
    {
        return Err(Error::Invalid);
    }
    let capability = rpc.volume_capability.ok_or(Error::Invalid)?;
    if capability.access_mode.map(|mode| mode.mode) != Some(Mode::SingleNodeWriter as i32) {
        return Err(Error::Invalid);
    }
    let Some(AccessType::Mount(mount)) = capability.access_type else {
        return Err(Error::Invalid);
    };
    if mount.fs_type != "ext4"
        || !mount.mount_flags.is_empty()
        || !mount.volume_mount_group.is_empty()
    {
        return Err(Error::Invalid);
    }

    let context = &mut rpc.volume_context;
    if context.remove(EPHEMERAL).as_deref() != Some("true") {
        return Err(Error::Forbidden);
    }
    let pod = PodInfo {
        name: pod_attribute(context, POD_NAME, dns_subdomain)?,
        namespace: pod_attribute(context, POD_NAMESPACE, dns_label)?,
        uid: pod_attribute(context, POD_UID, pod_uid)?,
        service_account: pod_attribute(context, SERVICE_ACCOUNT, dns_subdomain)?,
    };
    let reservation_id = context
        .remove("reservationID")
        .ok_or(Error::Invalid)?
        .parse()?;
    let role = context.remove("role").ok_or(Error::Invalid)?.parse()?;
    if !context.is_empty() {
        return Err(Error::Invalid);
    }
    let (uid, name) = volume_target(root, &rpc.target_path, &rpc.volume_id)?;
    if uid != pod.uid {
        return Err(Error::Forbidden);
    }
    let volume_name = name.to_owned();

    Ok(Publish {
        volume_id: rpc.volume_id,
        target_path: rpc.target_path.into(),
        pod,
        volume_name,
        reservation_id,
        role,
        read_only: rpc.readonly,
        fs_type: mount.fs_type,
    })
}

fn pod_attribute(
    context: &mut HashMap<String, String>,
    key: &str,
    valid: fn(&str) -> bool,
) -> Result<String, Error> {
    let value = context.remove(key).ok_or(Error::Forbidden)?;
    if !valid(&value) {
        return Err(Error::Invalid);
    }
    Ok(value)
}

fn parse_unpublish(rpc: wire::NodeUnpublishVolumeRequest, root: &str) -> Result<Unpublish, Error> {
    let (uid, name) = volume_target(root, &rpc.target_path, &rpc.volume_id)?;
    let pod_uid = uid.to_owned();
    let volume_name = name.to_owned();
    Ok(Unpublish {
        volume_id: rpc.volume_id,
        target_path: rpc.target_path.into(),
        pod_uid,
        volume_name,
    })
}

fn volume_target<'a>(
    root: &str,
    target: &'a str,
    volume_id: &str,
) -> Result<(&'a str, &'a str), Error> {
    let relative = target
        .strip_prefix(root)
        .and_then(|rest| rest.strip_prefix("/pods/"))
        .ok_or(Error::Invalid)?;
    let mut parts = relative.split('/');
    let (Some(uid), Some("volumes"), Some(KUBELET_VOLUME_PLUGIN), Some(name), Some("mount"), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(Error::Invalid);
    };
    if !pod_uid(uid) || !dns_label(name) {
        return Err(Error::Invalid);
    }

    // Kubernetes pkg/volume/csi.makeVolumeHandle binds an inline handle to
    // exactly the Pod UID and spec volume name (with no intervening separator).
    let id = volume_id.strip_prefix("csi-").ok_or(Error::Invalid)?;
    let hex = b"0123456789abcdef";
    if id.len() != 64
        || !Sha256::new()
            .chain_update(uid)
            .chain_update(name)
            .finalize()
            .iter()
            .zip(id.as_bytes().as_chunks::<2>().0)
            .all(|(&byte, pair)| {
                pair[0] == hex[usize::from(byte >> 4)] && pair[1] == hex[usize::from(byte & 15)]
            })
    {
        return Err(Error::Invalid);
    }
    Ok((uid, name))
}

fn pod_uid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
            }
        })
}

fn dns_label(value: &str) -> bool {
    let alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = value.as_bytes();
    bytes.len() <= 63
        && bytes.first().is_some_and(alnum)
        && bytes.last().is_some_and(alnum)
        && bytes.iter().all(|byte| alnum(byte) || *byte == b'-')
}

fn dns_subdomain(value: &str) -> bool {
    value.len() <= 253 && value.split('.').all(dns_label)
}

fn status(error: Error) -> Status {
    match error {
        Error::Invalid => Status::invalid_argument("invalid scratch volume request"),
        Error::Forbidden => Status::permission_denied("scratch volume binding not authorized"),
        Error::Conflict => Status::already_exists("scratch volume binding conflicts"),
        Error::Expired => Status::failed_precondition("scratch reservation expired"),
        Error::Geometry => Status::failed_precondition("scratch volume geometry is unsupported"),
        Error::Capacity => Status::resource_exhausted("scratch capacity unavailable"),
        Error::Unavailable => Status::unavailable("scratch node service unavailable"),
    }
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn absolute_path(path: &Path) -> io::Result<&str> {
    path.to_str()
        .filter(|value| {
            value.strip_prefix('/').is_some_and(|relative| {
                relative.split('/').all(|part| {
                    !part.is_empty() && !matches!(part, "." | "..") && !part.contains('\0')
                })
            })
        })
        .ok_or_else(|| invalid_input("CSI paths must be absolute, normalized UTF-8 paths"))
}

fn socket_parent(path: &Path) -> io::Result<&Path> {
    absolute_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid_input("CSI socket has no parent"))?;
    // Inspect top down so no untrusted or symlinked ancestor is ever followed.
    let mut ancestors = parent.ancestors().collect::<Vec<_>>();
    while let Some(directory) = ancestors.pop() {
        let meta = fs::symlink_metadata(directory)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "CSI socket ancestors must be root-owned, non-writable directories for other users",
            ));
        }
    }
    Ok(parent)
}

fn lock_directory(path: &Path) -> io::Result<File> {
    let file = File::open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "CSI socket directory is locked by another server",
        )),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

struct SocketPath<'a> {
    path: &'a Path,
    meta: Metadata,
}

fn remove_socket(path: &Path, original: &Metadata) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.file_type().is_socket()
                && meta.dev() == original.dev()
                && meta.ino() == original.ino() =>
        {
            fs::remove_file(path)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "CSI socket path was replaced",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

impl Drop for SocketPath<'_> {
    fn drop(&mut self) {
        let _ = remove_socket(self.path, &self.meta);
    }
}

async fn bind_socket(path: &Path) -> io::Result<(UnixListener, SocketPath<'_>)> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() || meta.uid() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "CSI socket path is occupied by an unowned entry",
                ));
            }
            match tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await {
                Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    remove_socket(path, &meta)?;
                }
                Ok(Err(error)) => return Err(error),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "CSI socket is in use",
                    ));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let listener = UnixListener::bind(path)?;
    let entry = SocketPath {
        path,
        meta: fs::symlink_metadata(path)?,
    };
    if entry.meta.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "CSI socket must be owned by root",
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok((listener, entry))
}

fn root_connections(listener: UnixListener) -> impl Stream<Item = io::Result<UnixStream>> {
    // Also reject peers queued between bind() and chmod(), regardless of umask.
    UnixListenerStream::new(listener).filter_map(|connection| match connection {
        Ok(stream) if stream.peer_cred().is_ok_and(|cred| cred.uid() == 0) => Some(Ok(stream)),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csi::wire::volume_capability::{AccessMode, AccessType, BlockVolume, MountVolume};

    const ROOT: &str = "/var/lib/kubelet";
    const UID: &str = "7a9bc818-f78a-4d82-a501-bfd6bbc65062";
    const VOLUME_ID: &str = "csi-d4aec640987b7670a787e7d5e62a8d4fa46e7b3bbc74897fc3efd75b12975c2a";
    const TARGET: &str = "/var/lib/kubelet/pods/7a9bc818-f78a-4d82-a501-bfd6bbc65062/volumes/kubernetes.io~csi/scratch-d/mount";
    const RESERVATION: &str = "aabbccddeeff00112233445566778899";

    fn publish_request() -> wire::NodePublishVolumeRequest {
        wire::NodePublishVolumeRequest {
            volume_id: VOLUME_ID.to_owned(),
            target_path: TARGET.to_owned(),
            volume_capability: Some(wire::VolumeCapability {
                access_mode: Some(AccessMode { mode: 1 }),
                access_type: Some(AccessType::Mount(MountVolume {
                    fs_type: "ext4".to_owned(),
                    ..Default::default()
                })),
            }),
            volume_context: [
                (EPHEMERAL, "true"),
                (POD_NAME, "build-7"),
                (POD_NAMESPACE, "builds"),
                (POD_UID, UID),
                (SERVICE_ACCOUNT, "build"),
                ("reservationID", RESERVATION),
                ("role", "D"),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .into(),
            ..Default::default()
        }
    }

    #[test]
    fn kubelet_inline_publish_and_unpublish_bind_the_same_endpoint() {
        let published = parse_publish(publish_request(), ROOT).expect("valid kubelet publish");
        assert_eq!(published.pod.uid, UID);
        assert_eq!(published.volume_name, "scratch-d");
        assert_eq!(published.target_path, Path::new(TARGET));
        assert_eq!(published.reservation_id.to_string(), RESERVATION);
        assert!(matches!(published.role, Role::D));

        let detached = parse_unpublish(
            wire::NodeUnpublishVolumeRequest {
                volume_id: VOLUME_ID.to_owned(),
                target_path: TARGET.to_owned(),
            },
            ROOT,
        )
        .expect("kubelet teardown needs no Pod metadata");
        assert_eq!(detached.target_path, published.target_path);
        assert_eq!(detached.pod_uid, published.pod.uid);
        assert_eq!(detached.volume_name, published.volume_name);
    }

    #[test]
    fn refuses_missing_pod_info_and_non_ephemeral_context() {
        for field in [EPHEMERAL, POD_NAME, POD_NAMESPACE, POD_UID, SERVICE_ACCOUNT] {
            let mut request = publish_request();
            request.volume_context.remove(field);
            assert!(
                matches!(parse_publish(request, ROOT), Err(Error::Forbidden)),
                "{field}"
            );
        }

        let mut persistent = publish_request();
        persistent
            .volume_context
            .insert(EPHEMERAL.to_owned(), "false".to_owned());
        assert!(matches!(
            parse_publish(persistent, ROOT),
            Err(Error::Forbidden)
        ));
    }

    #[test]
    fn refuses_target_aliases_and_foreign_bindings() {
        for target in [
            TARGET.replace("pods/", "pods//"),
            TARGET.replace("pods/", "pods/./"),
            TARGET.replace("pods/", "pods/../pods/"),
            TARGET.replace("/kubelet/", "/kubelet-other/"),
            TARGET.replace("/scratch-d/", "/scratch-i/"),
            TARGET.replace("kubernetes.io~csi", "kubernetes.io~empty-dir"),
            format!("{TARGET}/"),
        ] {
            let mut request = publish_request();
            request.target_path = target;
            assert!(matches!(parse_publish(request, ROOT), Err(Error::Invalid)));
        }

        let mut request = publish_request();
        request.volume_context.insert(
            POD_UID.to_owned(),
            "ba9bc818-f78a-4d82-a501-bfd6bbc65062".to_owned(),
        );
        assert!(matches!(
            parse_publish(request, ROOT),
            Err(Error::Forbidden)
        ));

        let request = wire::NodeUnpublishVolumeRequest {
            volume_id: VOLUME_ID.to_owned(),
            target_path: TARGET.replace("/scratch-d/", "/scratch-i/"),
        };
        assert!(matches!(
            parse_unpublish(request, ROOT),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn refuses_claims_outside_the_fixed_volume_contract() {
        let cases: [fn(&mut wire::NodePublishVolumeRequest); 8] = [
            |rpc| rpc.readonly = true,
            |rpc| rpc.staging_target_path = "/not-supported".to_owned(),
            |rpc| {
                _ = rpc
                    .volume_context
                    .insert("device".to_owned(), "/dev/example".to_owned())
            },
            |rpc| _ = rpc.volume_context.remove("reservationID"),
            |rpc| {
                _ = rpc
                    .volume_context
                    .insert("role".to_owned(), "persistent".to_owned())
            },
            |rpc| {
                rpc.volume_capability.as_mut().unwrap().access_mode = Some(AccessMode { mode: 5 })
            },
            |rpc| {
                rpc.volume_capability.as_mut().unwrap().access_type =
                    Some(AccessType::Block(BlockVolume {}));
            },
            |rpc| {
                rpc.volume_capability.as_mut().unwrap().access_type =
                    Some(AccessType::Mount(MountVolume {
                        fs_type: "xfs".to_owned(),
                        ..Default::default()
                    }));
            },
        ];
        for change in cases {
            let mut request = publish_request();
            change(&mut request);
            assert!(matches!(parse_publish(request, ROOT), Err(Error::Invalid)));
        }
    }
}
