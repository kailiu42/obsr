use std::fmt;
use std::path::Path;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_config::components::{KeyBackend as BackendConfig, PesignPolicy, SignerSettings};
use obsr_db::{
    config::{ConfigError, ConfigurationRepository, PgConfiguration},
    pool::Db,
    sign::{PgSigningKeys, PublicSigningKey, SigningKeyError, SigningKeyRepository},
    source::projects::{PgProjects, ProjectError, ProjectRepository},
};
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::proto::{
    ApkV2Purpose, CreateKeyRequest, CreateKeyResponse, DeleteKeyRequest, DeleteKeyResponse,
    ExtendKeyRequest, ExtendKeyResponse, HashAlgorithm, PrepareSignatureRequest,
    PrepareSignatureResponse, PublicKeyAlgorithm, RetiredKey, SignApkV2DigestRequest,
    SignApkV2DigestResponse, SignDigestRequest, SignDigestResponse, SignPesignDigestsRequest,
    SignPesignDigestsResponse, SignatureType,
    sign_service_server::{SignService, SignServiceServer},
};
use obsr_storage_client::{ServiceTokenError, server::token_review::TokenReviewSetupError};
use time::OffsetDateTime;
use tokio::{net::TcpListener, time::timeout};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Code, Request, Response, Status, transport::Server};
use zeroize::Zeroizing;

use crate::SignerAuthLayer;
use crate::backend::CryptoError;
use crate::cache::{PrivateKeys, crypto_failure};
use crate::envelope::EnvelopeBackend;
use crate::import;
use crate::keys::{self, DEFAULT_EXPIRY_DAYS, KeyMaterial, MAX_EXPIRY_DAYS};
use crate::project_cert;

mod backfill;
mod pesign;

const READINESS_TIMEOUT: Duration = Duration::from_secs(2);
const AUTO_EXTEND_WINDOW: time::Duration = time::Duration::days(14);
const MAX_CLOCK_SKEW: u32 = 5 * 60;
const SHA256_BYTES: usize = 32;

/// Options when generating a global key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalKeyMode {
    /// Retire and replace any active global key.
    Replace,
    /// Leave the active key unchanged if one already exists.
    IfMissing,
}

/// Failures loading the signer or its authentication policy.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignerSetupError {
    /// The configured key backend is not supported.
    #[error("unsupported signing key backend")]
    UnsupportedBackend,
    /// The KEK is not a base64 encoding of exactly 32 bytes.
    #[error("signer KEK must be 32 bytes encoded as standard base64")]
    InvalidKek,
    /// The TokenReview service credential is unreadable or malformed.
    #[error("cannot load Kubernetes TokenReview service credential")]
    ReviewerToken(#[from] ServiceTokenError),
    /// The TokenReview verifier could not be configured.
    #[error("cannot configure Kubernetes TokenReview")]
    Reviewer(#[from] TokenReviewSetupError),
}

/// Postgres-backed signing service with a bounded in-memory cache of unlocked keys.
#[derive(Clone)]
pub struct Signer {
    db: Db,
    private_keys: PrivateKeys,
    pesign: PesignPolicy,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer").finish_non_exhaustive()
    }
}

impl Signer {
    /// Loads the envelope KEK from the already validated signer configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration's KEK is invalid.
    pub fn from_settings(db: Db, settings: &SignerSettings) -> Result<Self, SignerSetupError> {
        let BackendConfig::Envelope { kek } = &settings.key_backend else {
            return Err(SignerSetupError::UnsupportedBackend);
        };
        let mut decoded = Zeroizing::new([0; 32]);
        let length = STANDARD
            .decode_slice(kek.expose().trim_ascii(), &mut decoded[..])
            .map_err(|_| SignerSetupError::InvalidKek)?;
        if length != decoded.len() {
            return Err(SignerSetupError::InvalidKek);
        }
        let backend = EnvelopeBackend::new(&decoded).map_err(|_| SignerSetupError::InvalidKek)?;
        Ok(Self {
            db,
            private_keys: PrivateKeys::new(
                backend,
                settings.max_concurrency.get() as usize,
                settings.key_cache_ttl.as_std(),
            ),
            pesign: settings.pesign.clone(),
        })
    }

    /// Checks that PostgreSQL is reachable and the active global key matches the loaded KEK.
    pub async fn is_ready(&self) -> bool {
        timeout(READINESS_TIMEOUT, async {
            let mut connection = self.db.pool().acquire().await.map_err(database_failure)?;
            let Some(key) = PgSigningKeys
                .active_global_key(&mut connection)
                .await
                .map_err(repository_failure)?
            else {
                return Ok(true);
            };
            let secret = PgSigningKeys
                .load_secret(&mut connection, key.id)
                .await
                .map_err(repository_failure)?;
            Ok::<_, Status>(
                secret.is_some_and(|secret| secret.kek_id() == self.private_keys.kek_id()),
            )
        })
        .await
        .is_ok_and(|result| matches!(result, Ok(true)))
    }

    /// Serves the internal gRPC interface until the supplied shutdown signal resolves.
    ///
    /// # Errors
    ///
    /// Returns a tonic transport error if the listener fails.
    pub async fn serve(
        &self,
        listener: TcpListener,
        auth: SignerAuthLayer,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<(), tonic::transport::Error> {
        let server = Server::builder()
            .layer(auth)
            .add_service(SignServiceServer::new(self.clone()))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown);
        tokio::select! {
            biased;
            result = server => result,
            never = self.backfill_certificates() => match never {},
        }
    }

    /// Installs a global RSA-4096 key and its public certificates, or keeps the existing key.
    ///
    /// # Errors
    ///
    /// Returns a status if key generation or persistence fails.
    pub async fn generate_global(
        &self,
        user_id: &str,
        mode: GlobalKeyMode,
    ) -> Result<PublicSigningKey, Status> {
        if mode == GlobalKeyMode::IfMissing {
            let mut connection = self.db.pool().acquire().await.map_err(database_failure)?;
            if let Some(existing) = PgSigningKeys
                .active_global_key(&mut connection)
                .await
                .map_err(repository_failure)?
            {
                return Ok(existing);
            }
        }
        let material = self
            .generate(user_id.to_owned(), DEFAULT_EXPIRY_DAYS)
            .await?;
        if mode == GlobalKeyMode::IfMissing {
            let mut tx = self.db.pool().begin().await.map_err(database_failure)?;
            let installed = PgSigningKeys
                .install_global_key_if_missing(&mut tx, &material.new_key(), &material.secret)
                .await
                .map_err(repository_failure)?;
            tx.commit().await.map_err(database_failure)?;
            Ok(installed.into_key())
        } else {
            self.replace(None, material).await
        }
    }

    /// Imports a global RSA OpenPGP key with an X.509 certificate and AES-GCM-wrapped private key.
    ///
    /// # Errors
    ///
    /// Returns a status if the files cannot be read, the key cannot be imported, or storage fails.
    pub async fn import_global(
        &self,
        secret_key_file: &Path,
        passphrase_file: Option<&Path>,
    ) -> Result<PublicSigningKey, Status> {
        let secret_key_file = secret_key_file.to_owned();
        let passphrase_file = passphrase_file.map(Path::to_owned);
        let material = self
            .private_keys
            .run(move |backend| {
                let secret = Zeroizing::new(std::fs::read(secret_key_file).map_err(|_| {
                    CryptoError::InvalidInput("could not read the secret key file")
                })?);
                let passphrase = passphrase_file
                    .map(|path| {
                        std::fs::read_to_string(path)
                            .map(Zeroizing::new)
                            .map_err(|_| {
                                CryptoError::InvalidInput("could not read the passphrase file")
                            })
                    })
                    .transpose()?;
                let passphrase = passphrase
                    .as_ref()
                    .map(|text| text.trim_end_matches(['\r', '\n']));
                import::import(backend, &secret, passphrase)
            })
            .await?;
        self.replace(None, material).await
    }

    async fn generate(&self, user_id: String, days: u32) -> Result<KeyMaterial, Status> {
        self.private_keys
            .run(move |backend| keys::generate(backend, &user_id, OffsetDateTime::now_utc(), days))
            .await
    }

    async fn replace(
        &self,
        project: Option<(&ProjectName, i64)>,
        material: KeyMaterial,
    ) -> Result<PublicSigningKey, Status> {
        let mut tx = self.db.pool().begin().await.map_err(database_failure)?;
        let previous = if let Some((name, id)) = project {
            PgProjects
                .lock(&mut tx, id)
                .await
                .map_err(project_failure)?;
            PgSigningKeys
                .resolve(&mut tx, name)
                .await
                .map_err(repository_failure)?
                .filter(|key| key.project_id == Some(id))
        } else {
            PgSigningKeys
                .active_global_key(&mut tx)
                .await
                .map_err(repository_failure)?
        };
        // The certificate and wrapped private key are already prepared and install together.
        let public = PgSigningKeys
            .create_or_replace(
                &mut tx,
                project.map(|(_, id)| id),
                &material.new_key(),
                &material.secret,
            )
            .await
            .map_err(repository_failure)?;
        tx.commit().await.map_err(database_failure)?;
        if let Some(previous) = previous {
            self.private_keys.invalidate(previous.id).await;
        }
        Ok(public)
    }

    async fn extend(
        &self,
        public: PublicSigningKey,
        now: OffsetDateTime,
        days: u32,
    ) -> Result<PublicSigningKey, Status> {
        let key_id = public.id;
        let key = self.private_keys.unlocked(&self.db, &public).await?;
        let (extended, pem) = self
            .private_keys
            .run(move |_| {
                let extended = keys::extend(&key, &public, now, days)?;
                let pem = project_cert::issue(
                    key.0.pair(),
                    &public.user_id,
                    now,
                    Some(extended.expires_at),
                )?;
                Ok((extended, pem))
            })
            .await?;
        let mut tx = self.db.pool().begin().await.map_err(database_failure)?;
        let mut public = PgSigningKeys
            .extend(
                &mut tx,
                key_id,
                &extended.public_key,
                Some(extended.expires_at),
            )
            .await
            .map_err(repository_failure)?;
        if !PgSigningKeys
            .set_certificate_if_current(&mut tx, &public, &pem)
            .await
            .map_err(repository_failure)?
        {
            return Err(Status::failed_precondition("active signing key changed"));
        }
        tx.commit().await.map_err(database_failure)?;
        public.ssl_certificate = Some(pem);
        Ok(public)
    }

    async fn sign_apk_digest(&self, request: &SignApkV2DigestRequest) -> Result<Vec<u8>, Status> {
        if !matches!(
            ApkV2Purpose::try_from(request.purpose),
            Ok(ApkV2Purpose::Package | ApkV2Purpose::Index)
        ) {
            return Err(Status::invalid_argument(
                "expected an APK v2 package or index purpose",
            ));
        }
        let digest: [u8; SHA256_BYTES] = request
            .sha256
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("expected a SHA-256 digest"))?;
        let project = ProjectName::try_from(request.project.as_str())
            .map_err(|_| Status::invalid_argument("invalid project name"))?;
        let changed =
            || Status::failed_precondition("active APK v2 signing key changed or expired");
        let public = {
            // A project deleted between the two reads must not appear to inherit a key.
            let mut tx = self
                .db
                .pool()
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .await
                .map_err(database_failure)?;
            project_id(&mut tx, &project).await?;
            let public = PgSigningKeys
                .resolve(&mut tx, &project)
                .await
                .map_err(repository_failure)?
                .ok_or_else(changed)?;
            tx.commit().await.map_err(database_failure)?;
            public
        };
        // The authoritative lookup excludes retired keys and must run even with a warm cache.
        if public.id != request.key_id
            || !public
                .fingerprint
                .eq_ignore_ascii_case(&request.fingerprint)
            || public
                .expires_at
                .is_some_and(|expires| expires <= OffsetDateTime::now_utc())
        {
            return Err(changed());
        }
        ApkPublicKey::from_armored(&public.public_key, &public.fingerprint)?;
        let unlocked = self.private_keys.unlocked(&self.db, &public).await?;
        self.private_keys
            .run(move |backend| backend.sign_digest(&unlocked, &digest))
            .await
    }
}

#[tonic::async_trait]
impl SignService for Signer {
    async fn prepare_signature(
        &self,
        request: Request<PrepareSignatureRequest>,
    ) -> Result<Response<PrepareSignatureResponse>, Status> {
        let request = request.into_inner();
        if !matches!(
            SignatureType::try_from(request.r#type),
            Ok(SignatureType::Binary | SignatureType::Text)
        ) {
            return Err(Status::invalid_argument(
                "expected a binary or text signature",
            ));
        }
        let project = project_name(request.project)?;
        let now = OffsetDateTime::now_utc();
        let now_seconds = u32::try_from(now.unix_timestamp())
            .map_err(|_| Status::internal("system clock is outside the OpenPGP time range"))?;
        let requested = requested_time(request.created, now_seconds).ok_or_else(|| {
            Status::invalid_argument("signature time is more than five minutes ahead")
        })?;

        let mut public = {
            let mut connection = self.db.pool().acquire().await.map_err(database_failure)?;
            PgSigningKeys
                .resolve(&mut connection, &project)
                .await
                .map_err(repository_failure)?
                .ok_or_else(|| Status::not_found("no signing key found"))?
        };
        if let Some(expires_at) = public.expires_at {
            if expires_at <= now {
                return Err(Status::not_found("signing key has expired"));
            }
            if expires_at - now < AUTO_EXTEND_WINDOW {
                public = self.extend(public, now, DEFAULT_EXPIRY_DAYS).await?;
            }
        }
        let identity = keys::public_identity(&public.public_key).map_err(crypto_failure)?;
        if !identity
            .fingerprint
            .eq_ignore_ascii_case(&public.fingerprint)
        {
            return Err(Status::internal(
                "signing key fingerprint does not match its public key",
            ));
        }
        let created = signature_time(requested, identity.created, now_seconds)
            .ok_or_else(|| Status::failed_precondition("signing key was created in the future"))?;
        Ok(Response::new(PrepareSignatureResponse {
            key_id: public.id,
            fingerprint: identity.fingerprint,
            v4_key_id: identity.v4_key_id,
            algorithm: PublicKeyAlgorithm::Rsa.into(),
            hash: HashAlgorithm::Sha256.into(),
            created,
            public_key: public.public_key,
        }))
    }

    async fn sign_digest(
        &self,
        request: Request<SignDigestRequest>,
    ) -> Result<Response<SignDigestResponse>, Status> {
        let request = request.into_inner();
        if request.hash != i32::from(HashAlgorithm::Sha256) || request.digest.len() != SHA256_BYTES
        {
            return Err(Status::invalid_argument("expected a SHA-256 digest"));
        }
        // The cache is not an authority for whether the key is still active.
        let unusable = || Status::failed_precondition("signing key is no longer usable");
        let public = {
            let mut connection = self.db.pool().acquire().await.map_err(database_failure)?;
            PgSigningKeys
                .public_key(&mut connection, request.key_id)
                .await
                .map_err(repository_failure)?
                .ok_or_else(unusable)?
        };
        if public.retired_at.is_some() {
            self.private_keys.invalidate(public.id).await;
            return Err(unusable());
        }
        if !public
            .fingerprint
            .eq_ignore_ascii_case(&request.fingerprint)
            || public
                .expires_at
                .is_some_and(|expires| expires <= OffsetDateTime::now_utc())
        {
            return Err(unusable());
        }
        let unlocked = self.private_keys.unlocked(&self.db, &public).await?;
        let signature = self
            .private_keys
            .run(move |backend| backend.sign_digest(&unlocked, &request.digest))
            .await?;
        Ok(Response::new(SignDigestResponse { signature }))
    }

    async fn sign_apk_v2_digest(
        &self,
        request: Request<SignApkV2DigestRequest>,
    ) -> Result<Response<SignApkV2DigestResponse>, Status> {
        let request = request.into_inner();
        let result = self.sign_apk_digest(&request).await;
        tracing::info!(
            project = ?request.project,
            key_id = request.key_id,
            fingerprint = ?request.fingerprint,
            purpose = ?ApkV2Purpose::try_from(request.purpose),
            result = ?result.as_ref().map_or_else(Status::code, |_| Code::Ok),
            "APK v2 digest signing"
        );
        result.map(|signature| Response::new(SignApkV2DigestResponse { signature }))
    }

    async fn sign_pesign_digests(
        &self,
        request: Request<SignPesignDigestsRequest>,
    ) -> Result<Response<SignPesignDigestsResponse>, Status> {
        let signatures = self.sign_pesign_batch(request.into_inner()).await?;
        Ok(Response::new(SignPesignDigestsResponse { signatures }))
    }

    async fn create_key(
        &self,
        request: Request<CreateKeyRequest>,
    ) -> Result<Response<CreateKeyResponse>, Status> {
        let request = request.into_inner();
        let project = project_name(request.project)?;
        let days = expiry_days(request.expire_days)?;
        let (project_id, instance) = {
            let mut connection = self.db.pool().acquire().await.map_err(database_failure)?;
            let project_id = project_id(&mut connection, &project).await?;
            let instance = PgConfiguration
                .get(&mut connection)
                .await
                .map_err(|error| match error {
                    ConfigError::Database(error) => database_failure(error),
                    _ => Status::internal("cannot load instance configuration"),
                })?
                .name;
            (project_id, instance)
        };
        let user_id = format!("{project} OBS Project <{project}@{instance}>");
        let material = self.generate(user_id, days).await?;
        let key = self.replace(Some((&project, project_id)), material).await?;
        Ok(Response::new(CreateKeyResponse {
            key_id: key.id,
            fingerprint: key.fingerprint,
            public_key: key.public_key,
        }))
    }

    async fn extend_key(
        &self,
        request: Request<ExtendKeyRequest>,
    ) -> Result<Response<ExtendKeyResponse>, Status> {
        let request = request.into_inner();
        let project = project_name(request.project)?;
        let days = expiry_days(request.days)?;
        let key = {
            let mut connection = self.db.pool().acquire().await.map_err(database_failure)?;
            let project_id = project_id(&mut connection, &project).await?;
            PgSigningKeys
                .resolve(&mut connection, &project)
                .await
                .map_err(repository_failure)?
                .filter(|key| key.project_id == Some(project_id))
                .ok_or_else(|| Status::not_found("project has no signing key of its own"))?
        };
        let key = self.extend(key, OffsetDateTime::now_utc(), days).await?;
        Ok(Response::new(ExtendKeyResponse {
            key_id: key.id,
            fingerprint: key.fingerprint,
            public_key: key.public_key,
        }))
    }

    async fn delete_key(
        &self,
        request: Request<DeleteKeyRequest>,
    ) -> Result<Response<DeleteKeyResponse>, Status> {
        let project = project_name(request.into_inner().project)?;
        let mut tx = self.db.pool().begin().await.map_err(database_failure)?;
        let id = project_id(&mut tx, &project).await?;
        let key = PgSigningKeys
            .retire_project_key(&mut tx, id)
            .await
            .map_err(repository_failure)?;
        tx.commit().await.map_err(database_failure)?;

        let retired = if let Some(key) = key {
            self.private_keys.invalidate(key.id).await;
            tracing::info!(
                %project,
                key_id = key.id,
                fingerprint = %key.fingerprint,
                "retired project signing key"
            );
            Some(RetiredKey {
                key_id: key.id,
                fingerprint: key.fingerprint,
            })
        } else {
            None
        };
        Ok(Response::new(DeleteKeyResponse { retired }))
    }
}

async fn project_id(
    connection: &mut sqlx::PgConnection,
    name: &ProjectName,
) -> Result<i64, Status> {
    PgProjects
        .get_by_name(connection, name)
        .await
        .map_err(project_failure)?
        .map(|project| project.id)
        .ok_or_else(|| Status::not_found("signing key project not found"))
}

fn project_name(raw: String) -> Result<ProjectName, Status> {
    raw.try_into()
        .map_err(|_| Status::invalid_argument("invalid project name"))
}

fn expiry_days(days: Option<u32>) -> Result<u32, Status> {
    let days = days.unwrap_or(DEFAULT_EXPIRY_DAYS);
    if (1..MAX_EXPIRY_DAYS).contains(&days) {
        Ok(days)
    } else {
        Err(Status::invalid_argument(
            "expiration days must be between 1 and 99999",
        ))
    }
}

fn signature_time(requested: u32, key_created: u32, now: u32) -> Option<u32> {
    (key_created <= now).then(|| requested.clamp(key_created, now))
}

fn requested_time(requested: Option<u32>, now: u32) -> Option<u32> {
    let requested = requested.unwrap_or(now);
    (requested <= now.saturating_add(MAX_CLOCK_SKEW)).then_some(requested)
}

pub(crate) fn database_failure(error: sqlx::Error) -> Status {
    let sqlstate = error.as_database_error().and_then(|error| error.code());
    tracing::warn!(?sqlstate, "signer database operation failed");
    Status::unavailable("signer database operation failed")
}

pub(crate) fn repository_failure(error: SigningKeyError) -> Status {
    match error {
        SigningKeyError::ProjectNotFound => Status::not_found("signing key project not found"),
        SigningKeyError::ActiveKeyNotFound | SigningKeyError::ActiveKeyConflict => {
            Status::failed_precondition("active signing key changed")
        }
        SigningKeyError::Database(error) => database_failure(error),
        _ => Status::internal("invalid stored signing key metadata"),
    }
}

fn project_failure(error: ProjectError) -> Status {
    match error {
        ProjectError::NotFound => Status::not_found("signing key project not found"),
        ProjectError::Database(error) => database_failure(error),
        _ => Status::internal("cannot load signing key project"),
    }
}

#[cfg(test)]
mod tests {
    use obsr_db::{
        storage::{
            NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
        },
        testing::TestDb,
    };
    use proptest::prelude::*;

    use super::*;

    pub(super) async fn create_project(db: &Db, project: &str) {
        let mut tx = db.pool().begin().await.expect("begin fixtures");
        for kind in [ShardKind::Src, ShardKind::Repo] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "default",
                        internal_url: "http://storage/",
                        external_url: "https://storage.example/",
                        default: ShardDefault::Promote,
                    },
                )
                .await
                .expect("register default storage");
        }
        PgProjects
            .create(&mut tx, &project.parse().expect("valid project"))
            .await
            .expect("create project");
        tx.commit().await.expect("commit fixtures");
    }

    #[tokio::test]
    async fn deleting_evicts_cached_private_keys() {
        let test = TestDb::start().await;
        let db = test.db();
        let project = "Signing";
        create_project(db, project).await;

        let replica = || Signer {
            db: db.clone(),
            private_keys: PrivateKeys::new(
                EnvelopeBackend::new(&[1; 32]).expect("test KEK"),
                1,
                Duration::from_secs(300),
            ),
            pesign: PesignPolicy::default(),
        };
        let (a, b) = (replica(), replica());
        let key = a
            .create_key(Request::new(CreateKeyRequest {
                project: project.into(),
                expire_days: None,
            }))
            .await
            .expect("create signing key")
            .into_inner();
        let sign = SignDigestRequest {
            key_id: key.key_id,
            fingerprint: key.fingerprint,
            hash: HashAlgorithm::Sha256.into(),
            digest: vec![3; SHA256_BYTES],
        };
        for signer in [&a, &b] {
            signer
                .sign_digest(Request::new(sign.clone()))
                .await
                .expect("warm private key cache");
            assert!(signer.private_keys.contains(key.key_id));
        }
        let mut mismatch = sign.clone();
        mismatch.fingerprint.clear();
        assert_eq!(
            b.sign_digest(Request::new(mismatch))
                .await
                .expect_err("wrong fingerprint")
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert!(b.private_keys.contains(key.key_id));

        a.delete_key(Request::new(DeleteKeyRequest {
            project: project.into(),
        }))
        .await
        .expect("retire key");
        assert!(!a.private_keys.contains(key.key_id));
        assert!(b.private_keys.contains(key.key_id));
        assert_eq!(
            b.sign_digest(Request::new(sign))
                .await
                .expect_err("retired key")
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert!(!b.private_keys.contains(key.key_id));
    }

    proptest! {
        #[test]
        fn signature_time_preserves_valid_requests_or_uses_the_nearest_bound(
            requested in any::<u32>(), first in any::<u32>(), last in any::<u32>(),
        ) {
            let (created, now) = (first.min(last), first.max(last));
            let actual = signature_time(requested, created, now).expect("nonempty time range");
            prop_assert!((created..=now).contains(&actual));
            let distance = actual.abs_diff(requested);
            prop_assert!(distance <= created.abs_diff(requested));
            prop_assert!(distance <= now.abs_diff(requested));
            if (created..=now).contains(&requested) {
                prop_assert_eq!(actual, requested);
            }
        }

        #[test]
        fn requested_times_never_overflow_the_future_skew_boundary(
            now in any::<u32>(), requested in any::<u32>(),
        ) {
            let within_skew = i64::from(requested) - i64::from(now) <= i64::from(MAX_CLOCK_SKEW);
            prop_assert_eq!(requested_time(Some(requested), now), within_skew.then_some(requested));
        }
    }

    #[test]
    fn signature_time_rejects_future_keys() {
        assert_eq!(signature_time(u32::MAX, u32::MAX, u32::MAX - 1), None);
    }

    #[test]
    fn request_time_skew_is_inclusive_and_safe_at_the_end_of_v4_time() {
        assert_eq!(requested_time(Some(400), 100), Some(400));
        assert_eq!(requested_time(Some(401), 100), None);
        assert_eq!(requested_time(Some(u32::MAX), u32::MAX - 1), Some(u32::MAX));
    }
}
