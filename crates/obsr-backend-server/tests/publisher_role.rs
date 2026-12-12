#![cfg(unix)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository as _,
};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use serde_json::json;
use sqlx::ConnectOptions as _;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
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
    publisher.terminate().await?;
    pg.close().await;
    Ok(())
}

struct PublisherProcess {
    child: Child,
    admin: SocketAddr,
}

impl PublisherProcess {
    fn spawn(dir: &Path, options: &PgConnectOptions) -> Result<Self> {
        let listener = TcpListener::bind(LOCAL)?;
        let admin = listener.local_addr()?;
        let config_path = dir.join("publisher.yaml");
        let mut url = options.to_url_lossy();
        let ssl_mode = match options.get_ssl_mode() {
            PgSslMode::Disable | PgSslMode::Allow => "disable",
            PgSslMode::Require => "require",
            PgSslMode::VerifyCa => "verify-ca",
            _ => "verify-full",
        };
        let mut database = json!({ "ssl_mode": ssl_mode });
        if let Some(password) = url.password() {
            let path = dir.join("postgres-password");
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)?
                .write_all(&decode_password(password)?)?;
            url.set_password(None)
                .map_err(|()| anyhow::anyhow!("remove password from fixture database URL"))?;
            database["password_file"] = json!(path);
        }
        if let Some((_, ca)) = url.query_pairs().find(|(key, _)| key == "sslrootcert") {
            database["ssl_root_cert_file"] = json!(ca);
        }
        url.set_query(None);
        database["url"] = json!(url.as_str());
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
            .kill_on_drop(true);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("OBSR__") {
                command.env_remove(key);
            }
        }
        drop(listener);
        let child = command.spawn().context("start obsr-backend publisher")?;
        Ok(Self { child, admin })
    }

    fn check_running(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!("publisher exited before SIGTERM: {status}");
        }
        Ok(())
    }

    async fn probe<T>(&self, path: &str, parse: impl FnOnce(u16, &str) -> T) -> Result<T> {
        time::timeout(Duration::from_secs(1), async {
            let mut tcp = TcpStream::connect(self.admin).await?;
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

// SQLx serializes the fixture password as percent-encoded URL user info.
fn decode_password(encoded: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(encoded.len());
    let mut parts = encoded.split('%');
    bytes.extend(parts.next().unwrap_or_default().bytes());
    for part in parts {
        let (hex, rest) = part
            .split_at_checked(2)
            .context("invalid password escape")?;
        bytes.push(u8::from_str_radix(hex, 16).context("invalid password escape")?);
        bytes.extend(rest.bytes());
    }
    Ok(bytes)
}
