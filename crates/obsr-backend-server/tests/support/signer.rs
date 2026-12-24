use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_config::components::{SignerConfig, SignerSettings};
use obsr_config::{EnvSource, FileSource, LoadOptions, load};
use obsr_db::pool::Db;
use obsr_signer::{Signer, SignerAuthLayer};
use obsr_storage_client::sign::SignClient;
use tokio::fs;
use tokio::net::TcpListener;

use crate::fixture_server::Server;

#[path = "token_review.rs"]
mod token_review;

use token_review::{ADMIN_ACCOUNT, SIGNING_ACCOUNT, TokenReview};

const AUDIENCE: &str = "obsr-signer";

pub(crate) struct SignerFixture {
    db: Db,
    root: PathBuf,
    review: TokenReview,
}

pub(crate) struct RunningSigner {
    pub(crate) admin: SignClient,
    pub(crate) client: SignClient,
    server: Server,
}

impl SignerFixture {
    pub(crate) async fn new(db: &Db, root: &Path) -> Result<Self> {
        Ok(Self {
            db: db.clone(),
            root: root.to_owned(),
            review: TokenReview::start(root, AUDIENCE).await?,
        })
    }

    pub(crate) async fn start(
        &self,
        name: &str,
        kek: [u8; 32],
        listen: SocketAddr,
    ) -> Result<(RunningSigner, SocketAddr)> {
        let settings = self.settings(name, kek, listen).await?;
        self.serve(settings).await
    }

    pub(crate) async fn serve(
        &self,
        settings: SignerSettings,
    ) -> Result<(RunningSigner, SocketAddr)> {
        let signer = Signer::from_settings(self.db.clone(), &settings)?;
        ensure!(signer.is_ready().await, "signer fixture not ready");
        let auth = SignerAuthLayer::from_settings(&settings).await?;
        let listener = TcpListener::bind(settings.listen).await?;
        let addr = listener.local_addr()?;
        let endpoint = format!("http://{addr}");
        let admin = SignClient::new(&endpoint, self.review.admin_token.clone())?;
        let client = SignClient::new(&endpoint, self.review.signing_token.clone())?;
        let server = Server::spawn(|shutdown| async move {
            signer
                .serve(listener, auth, shutdown.cancelled_owned())
                .await?;
            Ok(())
        });
        Ok((
            RunningSigner {
                admin,
                client,
                server,
            },
            addr,
        ))
    }

    pub(crate) async fn settings(
        &self,
        name: &str,
        kek: [u8; 32],
        listen: SocketAddr,
    ) -> Result<SignerSettings> {
        let dir = self.root.join(name);
        fs::create_dir(&dir).await?;
        let kek_file = dir.join("kek");
        let mut key = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&kek_file)?;
        write!(key, "{}", STANDARD.encode(kek))?;
        let config_file = dir.join("signer.yaml");
        fs::write(
            &config_file,
            format!(
                "\
database: {{url: 'postgres://obsr@localhost/obsr', max_connections: 8, min_connections: 1, acquire_timeout: 5s}}
signer:
  listen: '{listen}'
  key_backend: {{type: envelope, kek_file: {kek_file}}}
  max_concurrency: 4
  key_cache_ttl: 5m
  service_auth:
    audience: {AUDIENCE}
    allowed_service_accounts: ['{SIGNING_ACCOUNT}']
    token_review:
      api_server: '{endpoint}'
      ca_file: {ca_file}
      token_file: {review_token}
  key_admin_service_accounts: ['{ADMIN_ACCOUNT}']
",
                endpoint = self.review.endpoint,
                kek_file = serde_json::to_string(&kek_file)?,
                ca_file = serde_json::to_string(&self.review.ca_file)?,
                review_token = serde_json::to_string(&self.review.review_token)?,
            ),
        )
        .await?;
        let config = load::<SignerConfig>(&LoadOptions {
            file: FileSource::Path(config_file),
            env: EnvSource::Vars(Default::default()),
            ..LoadOptions::default()
        })?;
        Ok(config.signer)
    }

    pub(crate) async fn stop(self) -> Result<()> {
        self.review.server.stop().await
    }
}

impl RunningSigner {
    pub(crate) async fn stop(self) -> Result<()> {
        let Self {
            admin,
            client,
            server,
        } = self;
        drop(admin);
        drop(client);
        server.stop().await
    }
}
