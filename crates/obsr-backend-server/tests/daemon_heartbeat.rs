#![cfg(unix)]

mod role_config;

use std::{fs, path::Path, time::Duration};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_db::redis::{DaemonKind, DaemonState, Redis, RedisOptions};
use obsr_db::testing::TestDb;
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use serde_json::{Value, json};
use testcontainers_modules::{
    testcontainers::{ImageExt as _, runners::AsyncRunner as _},
    valkey::{VALKEY_PORT, Valkey},
};
use tokio::{process::Command, time};

#[tokio::test]
async fn roles_register_and_unregister_on_sigterm() -> Result<()> {
    // The binaries use the production key prefix, not TestRedis's random namespace.
    // Never point them at a shared external test service.
    let valkey = Valkey::default().with_tag("8.1").start().await?;
    let url = format!(
        "redis://{}:{}/",
        valkey.get_host().await?,
        valkey.get_host_port_ipv4(VALKEY_PORT).await?
    );
    let redis = Redis::new(url.as_str(), RedisOptions::default())?;
    let pg = TestDb::start().await;
    let root = tempfile::tempdir()?;
    let dir = root.path();
    let database = role_config::database(dir, &pg.db().pool().connect_options())?;
    for (role, kind, mut config) in configs(dir)? {
        config["database"] = database.clone();
        config["redis"] = json!({"url": url});
        config["probes"] = json!({"listen": "127.0.0.1:0"});
        let path = dir.join(format!("{role}.yaml"));
        fs::write(&path, serde_json::to_vec(&config)?)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-backend"));
        command
            .args([role, "--config"])
            .arg(path)
            .kill_on_drop(true);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("OBSR__") {
                command.env_remove(key);
            }
        }
        command.env("HOSTNAME", "backend-0");
        if kind == DaemonKind::Scheduler {
            command
                .args(["--pod", "scheduler-0", "--storage-token-file"])
                .arg(dir.join("token"));
        }
        let mut child = command.spawn()?;
        let mut tick = time::interval(Duration::from_millis(50));
        time::timeout(Duration::from_secs(20), async {
            loop {
                tick.tick().await;
                if let Some(status) = child.try_wait()? {
                    anyhow::bail!("{role} exited during startup: {status}");
                }
                let Some(entry) = redis
                    .daemon_snapshot()
                    .await?
                    .into_iter()
                    .find(|e| e.kind == kind)
                else {
                    continue;
                };
                let [instance] = entry.instances.as_slice() else {
                    continue;
                };
                if kind == DaemonKind::Scheduler {
                    assert_eq!(instance.arch.as_ref().map(|a| a.as_str()), Some("x86_64"));
                    assert_eq!(instance.instance, "scheduler-0");
                    if instance.scheduler.is_none() || instance.state == DaemonState::Booting {
                        continue;
                    }
                } else {
                    assert_eq!(instance.instance, "backend-0");
                    assert!(instance.scheduler.is_none());
                }
                assert_eq!(instance.state, DaemonState::Running);
                return Ok::<_, anyhow::Error>(());
            }
        })
        .await
        .with_context(|| format!("no running {role} heartbeat"))??;
        let pid = child.id().context("role exited before SIGTERM")?;
        let sent = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await?;
        ensure!(sent.success(), "send SIGTERM to {role}: {sent}");
        let status = time::timeout(Duration::from_secs(15), child.wait()).await??;
        ensure!(status.success(), "{role} shutdown: {status}");
        assert!(
            redis
                .daemon_snapshot()
                .await?
                .iter()
                .any(|e| e.kind == kind && e.instances.is_empty()),
            "{role} did not unregister"
        );
    }
    pg.close().await;
    valkey.rm().await?;
    Ok(())
}

fn configs(dir: &Path) -> Result<[(&'static str, DaemonKind, Value); 6]> {
    fs::create_dir(dir.join("srcstore"))?;
    fs::create_dir(dir.join("repostore"))?;
    let token = dir.join("token");
    role_config::private_file(&token, b"fixture-token")?;
    let ca = dir.join("ca.pem");
    fs::write(
        &ca,
        CertificateParams::default()
            .self_signed(&KeyPair::generate()?)?
            .pem(),
    )?;
    let auth = json!({
        "allowed_service_accounts": ["system:serviceaccount:obsr:api"],
        "token_review": {"api_server": "https://127.0.0.1:1/", "ca_file": ca, "token_file": token}
    });
    let key = KeyPair::generate_for(&PKCS_ED25519)?;
    let private = dir.join("dispatcher.pem");
    let public = dir.join("dispatcher.pub.pem");
    role_config::private_file(&private, key.serialize_pem().as_bytes())?;
    fs::write(&public, key.public_key_pem())?;
    let keys = json!([{"kid":"test", "public_key_file":public}]);
    let kek = dir.join("kek");
    role_config::private_file(&kek, STANDARD.encode([7; 32]).as_bytes())?;
    let storage = |role: &str| {
        json!({
            "listen":"127.0.0.1:0", "shard":"main", "data_dir":dir.join(role),
            "internal_url":format!("http://{role}/"), "external_url":format!("https://{role}.example.test/"),
            "reserve_free_bytes":0, "service_auth":auth, "capability_keys":keys
        })
    };
    let signer = "http://127.0.0.1:1";
    Ok([
        (
            "srcstore",
            DaemonKind::Srcserver,
            json!({"storage":storage("srcstore")}),
        ),
        (
            "repostore",
            DaemonKind::Repserver,
            json!({"storage":storage("repostore"), "signer_endpoint":signer}),
        ),
        (
            "publisher",
            DaemonKind::Publisher,
            json!({"publisher":{
                "data_dir":dir.join("repostore"), "createrepo_c":"/usr/bin/createrepo_c", "modifyrepo_c":"/usr/bin/modifyrepo_c",
                "max_concurrency":1, "signer_endpoint":signer
            }}),
        ),
        (
            "signer",
            DaemonKind::Signer,
            json!({"signer":{
                "listen":"127.0.0.1:0", "key_backend":{"type":"envelope", "kek_file":kek},
                "max_concurrency":1, "key_cache_ttl":"5m", "service_auth":auth
            }}),
        ),
        (
            "scheduler",
            DaemonKind::Scheduler,
            json!({"scheduler":{"arch":"x86_64", "solv_cache_dir":dir.join("solv")}}),
        ),
        (
            "dispatcher",
            DaemonKind::Dispatcher,
            json!({
                "oidc":{"issuer":"https://idp.example.test/", "audiences":["dispatcher"], "clock_skew":"30s", "jwks_cache_ttl":"10m", "roles_claim":"roles"},
                "dispatcher":{"listen":"127.0.0.1:0", "capability":{"signing_kid":"test", "signing_key_file":private, "verification_keys":keys}}
            }),
        ),
    ])
}
