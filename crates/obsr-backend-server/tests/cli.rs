use std::process::Command;

#[cfg(unix)]
mod role_config;

#[test]
fn implemented_roles_reject_a_missing_explicit_config() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("missing.yaml");
    for role in [
        "dispatcher",
        "scheduler",
        "srcstore",
        "repostore",
        "signer",
        "publisher",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-backend"))
            .args([role, "--config"])
            .arg(&config)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{role}: {stderr}");
        assert!(stderr.contains("configuration file not found"), "{stderr}");
    }
    Ok(())
}

#[test]
fn scheduler_rejects_invalid_architecture_and_missing_credentials() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("scheduler.yaml");
    let token = dir.path().join("missing-token");
    for (arch, error) in [
        ("invalid/arch", "invalid scheduler.arch"),
        ("x86_64", "read scheduler storage token"),
    ] {
        std::fs::write(
            &config,
            format!(
                "database:\n  url: postgres://obsr@postgres.example.test/obsr\n\
                 redis:\n  url: redis://valkey.example.test\n\
                 probes:\n  listen: '127.0.0.1:0'\n\
                 scheduler:\n  arch: {arch}\n  solv_cache_dir: /var/cache/obsr/solv\n"
            ),
        )?;
        let output = Command::new(env!("CARGO_BIN_EXE_obsr-backend"))
            .args(["scheduler", "--pod", "scheduler-0", "--config"])
            .arg(&config)
            .arg("--storage-token-file")
            .arg(&token)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{arch}: {stderr}");
        assert!(stderr.contains(error), "{arch}: {stderr}");
    }
    Ok(())
}

#[test]
fn global_key_commands_require_explicit_scope_before_loading_config() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    for args in [
        &["generate", "--user-id", "Test", "--if-missing"][..],
        &["import", "--secret-key-file", "key.pgp"],
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-backend"));
        command
            .args(["signer", "key"])
            .args(args)
            .arg("--config")
            .arg(dir.path().join("missing.yaml"));
        let rejected = command.output()?;
        assert_eq!(rejected.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("--global"));
        let configured = command.arg("--global").output()?;
        assert_eq!(configured.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&configured.stderr).contains("configuration file not found")
        );
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn dispatcher_pesign_preflight_uses_only_postgres_config() -> anyhow::Result<()> {
    use std::time::Duration;

    use obsr_db::source::projects::{PgProjects, ProjectRepository};
    use obsr_db::storage::{
        NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
    };
    use obsr_db::testing::TestDb;
    use serde_json::{Value, json};

    let test = TestDb::start().await;
    let pool = test.db().pool();
    let mut tx = pool.begin().await?;
    for (kind, internal_url, external_url) in [
        (
            ShardKind::Src,
            "http://src.internal.test",
            "https://src.external.test",
        ),
        (
            ShardKind::Repo,
            "http://repo.internal.test",
            "https://repo.external.test",
        ),
    ] {
        PgStorageShards
            .register_shard(
                &mut tx,
                NewStorageShard {
                    kind,
                    name: "main",
                    internal_url,
                    external_url,
                    default: ShardDefault::Promote,
                },
            )
            .await?;
    }
    PgProjects.create(&mut tx, &"Preflight".parse()?).await?;
    tx.commit().await?;

    let root = tempfile::tempdir()?;
    let dir = root.path();
    let config = dir.join("dispatcher.yaml");
    std::fs::write(
        &config,
        serde_json::to_vec(&json!({
            "database": role_config::database(dir, &pool.connect_options())?,
            "redis": { "url": "redis://127.0.0.1:1" },
            "oidc": {
                "issuer": "https://idp.example.test/",
                "audiences": ["dispatcher"],
                "clock_skew": "30s",
                "jwks_cache_ttl": "10m",
                "roles_claim": "roles"
            },
            "dispatcher": {
                "listen": "127.0.0.1:0",
                "capability": {
                    "signing_kid": "test",
                    "signing_key_file": dir.join("not-mounted.pem"),
                    "verification_keys": [{"kid": "test", "public_key_file": dir.join("not-mounted.pub")}]
                }
            }
        }))?,
    )?;
    let run = |project: &str| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_obsr-backend"));
        command
            .args(["dispatcher", "--config"])
            .arg(&config)
            .args(["--pesign-preflight", project])
            .kill_on_drop(true);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("OBSR__") {
                command.env_remove(key);
            }
        }
        async move { command.output().await }
    };
    let deadline = Duration::from_secs(10);
    let output = tokio::time::timeout(deadline, run("Preflight")).await??;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout)?,
        json!({"status": "missing-own-key"})
    );
    let missing = tokio::time::timeout(deadline, run("Unknown")).await??;
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("does not exist"));

    test.close().await;
    Ok(())
}
