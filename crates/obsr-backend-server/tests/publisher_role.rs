#![cfg(unix)]

mod role_config;

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository as _,
};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpSocket, TcpStream};
use tokio::process::{Child, Command};
use tokio::time::{self, Instant};

const LOCAL: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const SHARD: &str = "main";
const INIT_FAILURES: &str = "obsr_publisher_init_failures_total";

#[tokio::test]
async fn stays_alive_while_postgres_is_unreachable() -> Result<()> {
    // Keep the port reserved but never listen, so another test cannot reuse it.
    let closed = TcpSocket::new_v4()?;
    closed.bind(LOCAL)?;
    let addr = closed.local_addr()?;
    let options = format!("postgres://obsr@{addr}/obsr?sslmode=disable").parse()?;
    let dir = tempfile::tempdir()?;
    let mut publisher = PublisherProcess::spawn(dir.path(), &options)?;

    let alive_after = Instant::now() + Duration::from_secs(3);
    // The DB connector can spend longer than three seconds on its first attempt.
    publisher.wait_for_init_failure().await?;
    time::sleep_until(alive_after).await;
    publisher.check_unready().await?;
    publisher.terminate().await
}

#[tokio::test]
async fn recovers_once_volume_marker_and_shard_appear() -> Result<()> {
    let pg = TestDb::start().await;
    let dir = tempfile::tempdir()?;
    let options = pg.db().pool().connect_options();
    let mut publisher = PublisherProcess::spawn(dir.path(), &options)?;
    publisher.wait_for_init_failure().await?;
    publisher.check_unready().await?;

    let _volume = Volume::open(
        dir.path(),
        VolumeIdentity::new("repo", SHARD),
        VolumeOptions::default(),
    )
    .await?;
    let mut tx = pg.db().pool().begin().await?;
    PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: ShardKind::Repo,
                name: SHARD,
                internal_url: "http://repo.internal.test",
                external_url: "https://repo.external.test",
                default: ShardDefault::Promote,
            },
        )
        .await?;
    tx.commit().await?;

    publisher
        .wait_for_probe("/readyz", Duration::from_secs(30), |status, _| {
            status == 200
        })
        .await?;
    publisher.check_component_status("healthy").await?;
    publisher.terminate().await?;
    pg.close().await;
    Ok(())
}

struct PublisherProcess {
    child: Child,
    admin: SocketAddr,
    status: SocketAddr,
}

impl PublisherProcess {
    fn spawn(dir: &Path, options: &PgConnectOptions) -> Result<Self> {
        let listener = TcpListener::bind(LOCAL)?;
        let admin = listener.local_addr()?;
        let status_listener = TcpListener::bind(LOCAL)?;
        let status = status_listener.local_addr()?;
        let config_path = dir.join("publisher.yaml");
        let database = role_config::database(dir, options)?;
        let config = json!({
            "database": database,
            "probes": { "listen": admin.to_string() },
            "publisher": {
                "data_dir": dir,
                "createrepo_c": "/usr/bin/createrepo_c",
                "modifyrepo_c": "/usr/bin/modifyrepo_c",
                "max_concurrency": 1,
                "signer_endpoint": "http://127.0.0.1:1",
            },
        });
        fs::write(&config_path, serde_json::to_vec(&config)?)?;

        let mut command = Command::new(env!("CARGO_BIN_EXE_obsr-backend"));
        command
            .args(["publisher", "--config"])
            .arg(config_path)
            .env("OBSR_COMPONENT_STATUS_BIND", status.to_string())
            .kill_on_drop(true);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("OBSR__") {
                command.env_remove(key);
            }
        }
        drop(listener);
        drop(status_listener);
        let child = command.spawn().context("start obsr-backend publisher")?;
        Ok(Self {
            child,
            admin,
            status,
        })
    }

    fn check_running(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!("publisher exited before SIGTERM: {status}");
        }
        Ok(())
    }

    async fn probe<T>(&self, path: &str, parse: impl FnOnce(u16, &str) -> T) -> Result<T> {
        Self::probe_at(self.admin, path, parse).await
    }

    async fn probe_at<T>(
        addr: SocketAddr,
        path: &str,
        parse: impl FnOnce(u16, &str) -> T,
    ) -> Result<T> {
        time::timeout(Duration::from_secs(1), async {
            let mut tcp = TcpStream::connect(addr).await?;
            let request = format!("GET {path} HTTP/1.0\r\n\r\n");
            tcp.write_all(request.as_bytes()).await?;
            let mut response = String::new();
            tcp.read_to_string(&mut response).await?;
            let (headers, body) = response.split_once("\r\n\r\n").context("HTTP headers")?;
            let status = headers
                .lines()
                .next()
                .and_then(|line| line.split_ascii_whitespace().nth(1))
                .context("HTTP status")?
                .parse()?;
            Ok(parse(status, body))
        })
        .await
        .with_context(|| format!("{path} did not respond"))?
    }

    async fn wait_for_probe(
        &mut self,
        path: &str,
        within: Duration,
        expected: impl Fn(u16, &str) -> bool,
    ) -> Result<()> {
        time::timeout(within, async {
            loop {
                self.check_running()?;
                if self.probe(path, &expected).await.is_ok_and(|found| found) {
                    return Ok(());
                }
                time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .with_context(|| format!("{path} did not reach its expected state within {within:?}"))?
    }

    async fn wait_for_init_failure(&mut self) -> Result<()> {
        self.wait_for_probe("/metrics", Duration::from_secs(15), |status, body| {
            status == 200
                && body.lines().any(|line| {
                    line.split_once(' ').is_some_and(|(name, value)| {
                        name == INIT_FAILURES && value.parse::<f64>().is_ok_and(|n| n > 0.0)
                    })
                })
        })
        .await
        .context("wait for publisher to encounter a startup failure")
    }

    async fn check_unready(&mut self) -> Result<()> {
        self.check_running()?;
        let live = self.probe("/livez", |status, _| status).await?;
        let ready = self.probe("/readyz", |status, _| status).await?;
        assert_eq!(
            live, 200,
            "publisher must remain live during startup failure"
        );
        assert_eq!(ready, 503, "publisher must report the startup failure");
        self.check_component_status("degraded").await?;
        for path in ["/livez", "/readyz", "/metrics"] {
            let code = Self::probe_at(self.status, path, |status, _| status).await?;
            assert_eq!(code, 404, "{path} must stay on the admin port");
        }
        Ok(())
    }

    async fn check_component_status(&self, expected: &str) -> Result<()> {
        for addr in [self.admin, self.status] {
            let report = Self::probe_at(addr, "/internal/status", |status, body| {
                assert_eq!(status, 200);
                serde_json::from_str::<serde_json::Value>(body)
            })
            .await??;
            assert_eq!(report["name"], "publisher");
            assert_eq!(report["status"], expected);
        }
        Ok(())
    }

    async fn terminate(mut self) -> Result<()> {
        self.check_running()?;
        let pid = self.child.id().context("publisher has no running PID")?;
        let sent = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await?;
        ensure!(sent.success(), "send SIGTERM to publisher: {sent}");
        let status = time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .context("publisher did not exit within 10 seconds of SIGTERM")??;
        ensure!(status.success(), "publisher failed shutdown: {status}");
        Ok(())
    }
}
