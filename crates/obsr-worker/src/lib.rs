//! Domain: `obsr-worker`.
//!
//! Owns build worker sessions, native build input
//! preparation, log streaming, and the binary cache.
//!
//! RFC-0001 §§4, 8–9; OBSR-23.

mod auth;
mod cache;
mod cgroup;
mod config;
mod executor;
mod gateway;
mod hostinfo;
mod inputs;
mod kube;
mod logs;
pub mod pod;
mod project_certificate;
mod project_public_key;
mod recipe_checks;
mod resources;
mod session;
mod slot;
mod upload;
mod yocto;

use std::{collections::BTreeSet, ffi::OsStr, path::Path, sync::Arc};

use anyhow::{Result, ensure};
use obsr_builder::core::TrustedProfile;
use obsr_proto::{
    PROJECT_BOOT_PROTOCOL_REVISION, RESOURCE_PROTOCOL_REVISION, YOCTO_CAPABILITY,
    YOCTO_PROTOCOL_REVISION,
    worker::v1::{ExecutionClass, Hello},
};
use obsr_storage_client::worker::WorkerDataPlane;
use obsr_telemetry::{
    Health, LogFormat, LogOptions, admin_router, init_logging, install_metrics, serve_admin,
};
use tokio::sync::watch;

use config::WorkerConfig;

mod component {
    include!(concat!(env!("OUT_DIR"), "/component.rs"));
}

const EMBEDDED_AGENT: &[u8] = include_bytes!(env!("OBSR_EMBEDDED_AGENT"));

struct Runtime {
    config: WorkerConfig,
    gateway: gateway::Gateway,
    plane: WorkerDataPlane,
    cache: cache::BinaryCache,
    resources: resources::Resources,
    native_kvm: Option<Arc<TrustedProfile>>,
    cgroups: Option<Arc<cgroup::Cgroups>>,
    kube: Option<kube::Controller>,
    yocto: Option<yocto::Host>,
    ready: watch::Sender<bool>,
}

/// Returns the daemon's JSON configuration schema.
pub fn schema() -> schemars::Schema {
    schemars::schema_for!(WorkerConfig)
}

/// Checks local settings and credentials without contacting the dispatcher.
pub async fn validate(path: &Path) -> Result<()> {
    let config = WorkerConfig::load(path)?;
    executor::native::load(&config)?;
    config.plane()?;
    if let Some(settings) = &config.yocto {
        settings.clients(&config)?;
    }
    gateway::Gateway::new(&config).await?;
    Ok(())
}

/// Runs the worker until shutdown, upgrade or a fatal startup error.
pub async fn run(path: &Path) -> Result<()> {
    let _guard = init_logging(&LogOptions {
        service: "obsr-worker",
        format: LogFormat::Auto,
        filter: None,
    })?;
    let config = WorkerConfig::load(path)?;
    let native_kvm = executor::native::load(&config)?.map(Arc::new);
    let health = Health::new();
    let session_ready = health.component("gateway");
    let router = admin_router(health, Some(install_metrics()?));
    let admin = serve_admin(config.telemetry.listen, router, std::future::pending());
    let (ready, mut status) = watch::channel(false);
    let supervise = async {
        let cache = cache::BinaryCache::open(&config.cache).await?;
        tokio::fs::create_dir_all(&config.build.root_dir).await?;
        // The cache lock alone does not protect two differently configured
        // daemons pointing at the same build roots.
        let roots = std::fs::File::open(&config.build.root_dir)?;
        roots.try_lock()?;
        let plane = config.plane()?;
        let gateway = gateway::Gateway::new(&config).await?;
        let vm = config.build.vm_type;
        let kube = match &config.kubernetes {
            Some(settings) => {
                Some(kube::Controller::new(settings, config.build.root_dir.clone()).await?)
            }
            None => None,
        };
        let cgroups = if config.yocto.is_some() {
            Some(Arc::new(cgroup::Cgroups::setup_yocto(vm)?))
        } else if kube.is_some() {
            None
        } else {
            Some(Arc::new(cgroup::Cgroups::setup_native()?))
        };
        // Remove containers before touching stale cgroups or mount sources.
        let yocto = match &config.yocto {
            Some(settings) => Some(yocto::Host::open(settings, &config).await?),
            None => None,
        };
        for slot in if kube.is_none() {
            stale_slots(&config, cgroups.as_deref())?
        } else {
            BTreeSet::new()
        } {
            let root = config.build.root_dir.join(slot.to_string());
            if root.try_exists()? {
                ensure!(
                    root.symlink_metadata()?.is_dir()
                        && root.join(slot::OWNER).symlink_metadata()?.is_file(),
                    "refusing cleanup of an unmanaged slot directory"
                );
            }
            if let Some(groups) = &cgroups {
                groups.cleanup(slot, config.build.kill_grace).await?;
            }
            executor::clear_root(&root).await?;
        }
        if let Some(host) = &yocto {
            // In KVM the cgroup owns QEMU and virtiofsd. Reap both before
            // removing the stale work disk or virtiofs mount sources.
            host.cleanup_workspaces()?;
        }
        let mut resources = resources::Resources::discover(
            &config,
            cache.remaining_growth().await,
            cgroups.is_some(),
        )?;
        let mut hello = hostinfo::hello(&config)?;
        if let Some(kube) = &kube {
            resources.include_runtime_overhead(kube.overhead().await?)?;
            kube.preflight().await?;
        }
        if vm != executor::VmType::Podman || cgroups.is_some() {
            hello.protocol_revision = RESOURCE_PROTOCOL_REVISION;
            // Hello describes nominal capacity; live disk pressure gates Ready.
            hello.capacity = Some(resources.advertised(resources.remaining([])));
            hello.execution_class = match vm {
                executor::VmType::Kvm => ExecutionClass::Kvm,
                executor::VmType::Podman => ExecutionClass::Container,
                executor::VmType::Kube
                    if config
                        .kubernetes
                        .as_ref()
                        .is_some_and(kube::Kubernetes::is_kata) =>
                {
                    ExecutionClass::Kata
                }
                executor::VmType::Kube => ExecutionClass::Container,
            } as i32;
            hello.capabilities.clone_from(&config.worker.capabilities);
            if yocto.is_some() {
                hello.protocol_revision = YOCTO_PROTOCOL_REVISION;
                hello.capabilities.push(YOCTO_CAPABILITY.to_owned());
            }
            if native_kvm.is_some() {
                hello.protocol_revision = PROJECT_BOOT_PROTOCOL_REVISION;
                hello
                    .capabilities
                    .push(executor::native::CAPABILITY.to_owned());
            } else if kube.is_some() {
                hello.capabilities.push(kube::NATIVE_CAPABILITY.to_owned());
            }
            advertise_pesign(&mut hello, &config, EMBEDDED_AGENT);
        }
        session::run(
            Arc::new(Runtime {
                config,
                gateway,
                plane,
                cache,
                resources,
                native_kvm,
                cgroups,
                kube,
                yocto,
                ready,
            }),
            hello,
        )
        .await
    };
    let monitor = async {
        while status.changed().await.is_ok() {
            let active = *status.borrow_and_update();
            session_ready.set(active);
            metrics::gauge!("obsr_worker_ready").set(u8::from(active) as f64);
        }
        std::future::pending::<()>().await
    };
    tokio::select! {
        result = admin => Ok(result?),
        result = supervise => result,
        () = monitor => unreachable!(),
    }
}

fn advertise_pesign(hello: &mut Hello, config: &WorkerConfig, embedded_agent: &[u8]) {
    if config.build.vm_type != executor::VmType::Kvm || config.yocto.is_some() {
        return;
    }
    // Project guests must negotiate the required PESIGN feature at run time.
    if !embedded_agent.is_empty() {
        hello
            .capabilities
            .push(executor::pesign::CAPABILITY.to_owned());
    }
}

fn stale_slots(config: &WorkerConfig, cgroups: Option<&cgroup::Cgroups>) -> Result<BTreeSet<u32>> {
    let mut slots = BTreeSet::new();
    if let Some(cgroups) = cgroups {
        slots.extend(cgroups.slots()?);
    }
    for entry in std::fs::read_dir(&config.build.root_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(slot) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if name != OsStr::new(&slot.to_string()) {
            continue;
        }
        // Also recover an old managed root when the configured slot count was
        // reduced. Don't inspect unrelated roots outside the configured range.
        if slot < config.worker.slots
            || (entry.file_type()?.is_dir()
                && entry
                    .path()
                    .join(slot::OWNER)
                    .symlink_metadata()
                    .is_ok_and(|meta| meta.is_file()))
        {
            slots.insert(slot);
        }
    }
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_only_hello_offers_pesign_only_with_an_embedded_agent() -> Result<()> {
        let config: WorkerConfig = serde_saphyr::from_str(
            r#"
worker: {id: worker, pool: test, hostarch: x86_64}
gateway: {url: 'https://gateway.example'}
oidc: {issuer: 'https://idp.example', client_id: test, client_secret_file: /unused}
storage: {trusted_origins: ['https://storage.example']}
build: {root_dir: /unused/build, vm_type: kvm, native_kvm: {}}
cache: {dir: /unused/cache}
"#,
        )?;
        for (agent, expected) in [(&[][..], false), (&b"embedded agent"[..], true)] {
            let mut hello = Hello::default();
            advertise_pesign(&mut hello, &config, agent);
            assert_eq!(
                hello
                    .capabilities
                    .iter()
                    .any(|cap| cap == executor::pesign::CAPABILITY),
                expected
            );
        }
        Ok(())
    }
}
