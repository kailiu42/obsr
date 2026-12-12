use std::{fs, time::Duration};

use aws_lc_rs::rand;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::ApiConfig};
use obsr_db::auth::{
    sessions::{NewSession, PgSessions, SessionHash, SessionRepository, SessionTokens},
    users::{PgUsers, UserRepository},
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;

/// A BFF with an unused issuer: these tests exercise application reads, not OIDC.
pub fn config() -> ApiConfig {
    let dir = tempfile::tempdir().expect("isolated UI config");
    let file = dir.path().join("api.yaml");
    let secret = dir.path().join("web-secret");
    let keys = dir.path().join("session-keys");
    fs::write(&secret, "fixture-secret").expect("write test client secret");
    fs::write(&keys, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").expect("write test key");
    fs::write(
        &file,
        format!(
            "
database: {{url: 'postgres://unused@localhost/unused'}}
redis: {{url: 'redis://localhost:6379'}}
public:
  domain_mode: single
  api_url: 'https://api.example.test'
api:
  rate_limit:
    enabled: false
oidc:
  issuer: 'https://issuer.example.test/'
  audiences: [obsr-api]
  clock_skew: '0s'
  jwks_cache_ttl: '10m'
  web_client:
    client_id: obsr-webui
    client_secret_file: '{}'
    session_keys_file: '{}'
    scopes: [openid, profile, email]
",
            secret.display(),
            keys.display()
        ),
    )
    .expect("write UI fixture config");
    obsr_config::load(&LoadOptions {
        file: FileSource::Path(file),
        env: EnvSource::None,
        ..LoadOptions::default()
    })
    .expect("load UI fixture config")
}

/// Issue a live session for a user already provisioned in this test database.
pub async fn cookie(pool: &PgPool, login: &str) -> String {
    let mut tx = pool.begin().await.expect("begin session fixture");
    let user = PgUsers
        .get_by_login(&mut tx, &login.parse().expect("valid test login"))
        .await
        .expect("load test account")
        .expect("provisioned test account");
    let mut token = [0; 32];
    rand::fill(&mut token).expect("session token");
    let token = BASE64_URL_SAFE_NO_PAD.encode(token);
    let expires_at = OffsetDateTime::now_utc() + Duration::from_secs(3600);
    PgSessions
        .create(
            &mut tx,
            NewSession {
                id_hash: SessionHash(Sha256::digest(token.as_bytes()).into()),
                user_id: user.id,
                csrf_secret: &[42; 32],
                tokens: SessionTokens {
                    refresh_token_sealed: None,
                    id_token_sealed: None,
                    access_expires_at: expires_at,
                    idp_sid: None,
                },
                expires_at,
            },
        )
        .await
        .expect("create test session");
    tx.commit().await.expect("commit test session");
    format!("__Host-obsr_session={token}")
}
