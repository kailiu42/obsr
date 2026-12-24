//! Loopback signer for exercising signing clients and executor failure handling.

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use pgp::composed::{KeyType, SecretKeyParamsBuilder};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::{
    KeyDetails as _, KeyVersion, Password, SignatureBytes, SigningKey as _, Timestamp,
};
use rand::{SeedableRng, rngs::StdRng};
use rsa::traits::PublicKeyParts as _;
use tempfile::NamedTempFile;
use tokio::net::TcpListener;
use tokio::sync::OnceCell;
use tokio::task::{self, JoinHandle};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Code, Request, Response, Status};

use super::SignClient;
use super::apk;
use super::proto::sign_service_server::{SignService, SignServiceServer};
use super::proto::{
    ApkV2Purpose, CreateKeyRequest, CreateKeyResponse, DeleteKeyRequest, DeleteKeyResponse,
    ExtendKeyRequest, ExtendKeyResponse, HashAlgorithm as WireHash, PrepareSignatureRequest,
    PrepareSignatureResponse, PublicKeyAlgorithm, SignApkV2DigestRequest, SignApkV2DigestResponse,
    SignDigestRequest, SignDigestResponse, SignPesignDigestsRequest, SignPesignDigestsResponse,
    SignatureType,
};

const TEST_KEY_ID: i64 = 1;
const TEST_TOKEN: &str = "obsr-test-signer-token";
const DEFAULT_KEY_SEED: u64 = 1_600_000_000;

/// A persistent failure injected until replaced via [`TestSigner::set_fault`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fault {
    /// The signer operates normally.
    #[default]
    None,
    /// Signing RPCs return `UNAVAILABLE`.
    Unavailable,
    /// Signing RPCs return the supplied gRPC status code.
    Status(Code),
    /// Digest signing fails before producing a signature.
    BackendError,
    /// Preparing a text signature fails; binary signing still works.
    CleartextBackendError,
    /// Digest signing returns a valid signature for a different digest.
    BadSignature,
    /// No usable key resolves on `PrepareSignature`.
    MissingKey,
}

/// A test-only signer with a fixture RSA key, an authenticated client, and switchable faults.
///
/// The loopback server shuts down when this handle is dropped.
#[derive(Debug)]
pub struct TestSigner {
    client: SignClient,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
    fault: Arc<Mutex<Fault>>,
    fixture: Arc<Fixture>,
    _token: NamedTempFile,
}

impl TestSigner {
    /// Starts a loopback signer using the shared test key.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture or local transport cannot be initialized.
    pub async fn new() -> Result<Self, Status> {
        static FIXTURE: OnceCell<Arc<Fixture>> = OnceCell::const_new();
        let fixture = FIXTURE
            .get_or_try_init(|| Fixture::generate(DEFAULT_KEY_SEED, TEST_KEY_ID))
            .await?;
        Self::start(Arc::clone(fixture)).await
    }

    /// Starts a loopback signer with a test key generated deterministically from `seed`.
    ///
    /// Use a seed other than `1_600_000_000` to exercise rotation from the shared key.
    /// The signer's numeric service key ID stays the same across seeds.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture or local transport cannot be initialized.
    pub async fn with_seed(seed: u64) -> Result<Self, Status> {
        Self::with_seed_and_key_id(seed, TEST_KEY_ID).await
    }

    /// Starts a signer whose service key ID matches a test database key.
    ///
    /// The seed determines the OpenPGP key; the service ID identifies its database row.
    ///
    /// # Errors
    ///
    /// Returns an error if the fixture or local transport cannot be initialized.
    pub async fn with_seed_and_key_id(seed: u64, key_id: i64) -> Result<Self, Status> {
        Self::start(Fixture::generate(seed, key_id).await?).await
    }

    async fn start(fixture: Arc<Fixture>) -> Result<Self, Status> {
        let token =
            NamedTempFile::new().map_err(|_| Status::internal("could not create test token"))?;
        tokio::fs::write(token.path(), TEST_TOKEN)
            .await
            .map_err(|_| Status::internal("could not write test token"))?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| Status::internal("could not bind test signer"))?;
        let address = listener
            .local_addr()
            .map_err(|_| Status::internal("could not determine test signer address"))?;
        let client = SignClient::new(&format!("http://{address}"), token.path().to_owned())
            .map_err(|_| Status::internal("could not configure test signer client"))?;
        let fault = Arc::new(Mutex::new(Fault::None));
        let task = task::spawn(
            Server::builder()
                .add_service(SignServiceServer::new(TestService {
                    fault: Arc::clone(&fault),
                    fixture: Arc::clone(&fixture),
                }))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        Ok(Self {
            client,
            task,
            fault,
            fixture,
            _token: token,
        })
    }

    /// Clones the authenticated client for this signer.
    #[must_use]
    pub fn client(&self) -> SignClient {
        self.client.clone()
    }

    /// Returns the fixture's ASCII-armored public key.
    #[must_use]
    pub fn public_key(&self) -> &str {
        &self.fixture.params.public_key
    }

    /// Replaces the current fault, affecting subsequent requests.
    ///
    /// # Panics
    ///
    /// Panics if the fixture's fault lock is poisoned.
    pub fn set_fault(&self, fault: Fault) {
        *self.fault.lock().expect("test signer fault lock poisoned") = fault;
    }
}

impl Drop for TestSigner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Fixture {
    #[expect(
        clippy::disallowed_types,
        reason = "the loopback signer uses a test-only OpenPGP private key"
    )]
    signer: pgp::composed::SignedSecretKey,
    params: PrepareSignatureResponse,
    signature_width: usize,
}

impl std::fmt::Debug for Fixture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fixture").finish_non_exhaustive()
    }
}

impl Fixture {
    async fn generate(seed: u64, key_id: i64) -> Result<Arc<Self>, Status> {
        task::spawn_blocking(move || Self::new(seed, key_id).map(Arc::new))
            .await
            .map_err(|_| Status::internal("test key generator stopped"))?
    }

    fn new(seed: u64, key_id: i64) -> Result<Self, Status> {
        // The fixed epoch predates the RPM fixtures.
        let signer = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::Rsa(2048))
            .primary_user_id("OBSR test signing key <signer@example.invalid>".to_owned())
            .can_sign(true)
            .can_certify(true)
            .created_at(Timestamp::from_secs(1_700_000_000))
            .build()
            .map_err(|_| Status::internal("invalid test key parameters"))?
            .generate(&mut StdRng::seed_from_u64(seed))
            .map_err(|_| Status::internal("could not generate test signing key"))?;
        let public = signer.to_public_key();
        let v4_key_id = public
            .legacy_key_id()
            .as_ref()
            .try_into()
            .map(u64::from_be_bytes)
            .map_err(|_| Status::internal("invalid test key ID"))?;
        let fingerprint = public.fingerprint().to_string().to_ascii_uppercase();
        let public_key = public
            .to_armored_string(Default::default())
            .map_err(|_| Status::internal("could not armor test signing key"))?;
        Ok(Self {
            signer,
            signature_width: apk::rsa_key(&public)?.size(),
            params: PrepareSignatureResponse {
                key_id,
                fingerprint,
                v4_key_id,
                algorithm: PublicKeyAlgorithm::Rsa.into(),
                hash: WireHash::Sha256.into(),
                created: public.created_at().as_secs(),
                public_key,
            },
        })
    }
}

struct TestService {
    fault: Arc<Mutex<Fault>>,
    fixture: Arc<Fixture>,
}

impl TestService {
    fn check<T>(&self, request: &Request<T>) -> Result<Fault, Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if token != Some(TEST_TOKEN) {
            return Err(Status::unauthenticated("invalid test signer token"));
        }
        let fault = *self.fault.lock().expect("test signer fault lock poisoned");
        if fault == Fault::Unavailable {
            return Err(Status::unavailable("test signer is unavailable"));
        }
        Ok(fault)
    }

    fn check_signing<T>(&self, request: &Request<T>) -> Result<Fault, Status> {
        match self.check(request)? {
            Fault::Status(code) => Err(Status::new(code, "injected signing RPC failure")),
            fault => Ok(fault),
        }
    }

    async fn sign_sha256(
        &self,
        mut digest: Vec<u8>,
        fault: Fault,
        fixed_width: bool,
    ) -> Result<Vec<u8>, Status> {
        if fault == Fault::BackendError {
            return Err(Status::internal("injected signing backend failure"));
        }
        if fault == Fault::BadSignature {
            digest[0] ^= 1;
        }
        let fixture = Arc::clone(&self.fixture);
        let signature = task::spawn_blocking(move || {
            fixture
                .signer
                .primary_key
                .sign(&Password::empty(), HashAlgorithm::Sha256, &digest)
        })
        .await
        .map_err(|_| Status::internal("test RSA signing task failed"))?
        .map_err(|_| Status::internal("test RSA signing failed"))?;
        let SignatureBytes::Mpis(mpis) = signature else {
            return Err(Status::internal("expected a test RSA signature MPI"));
        };
        let [mpi] = mpis.as_slice() else {
            return Err(Status::internal("expected one test RSA signature MPI"));
        };
        let raw = mpi.as_ref();
        if !fixed_width {
            return Ok(raw.to_vec());
        }
        // OpenPGP MPIs can omit leading zero bytes; APK expects the full RSA modulus width.
        let width = self.fixture.signature_width;
        let offset = width - raw.len();
        let mut signature = Vec::with_capacity(width);
        signature.resize(offset, 0);
        signature.extend_from_slice(raw);
        Ok(signature)
    }
}

#[cfg(test)]
mod tests;

#[tonic::async_trait]
impl SignService for TestService {
    async fn prepare_signature(
        &self,
        request: Request<PrepareSignatureRequest>,
    ) -> Result<Response<PrepareSignatureResponse>, Status> {
        match self.check_signing(&request)? {
            Fault::MissingKey => return Err(Status::not_found("no usable test signing key")),
            Fault::CleartextBackendError if request.get_ref().r#type() == SignatureType::Text => {
                return Err(Status::internal(
                    "injected cleartext signing backend failure",
                ));
            }
            _ => {}
        }
        if !matches!(
            request.get_ref().r#type(),
            SignatureType::Binary | SignatureType::Text
        ) {
            return Err(Status::invalid_argument("specify a signature type"));
        }
        let mut response = self.fixture.params.clone();
        let now = Timestamp::now().as_secs();
        if let Some(created) = request.into_inner().created {
            if created > now.saturating_add(300) {
                return Err(Status::invalid_argument(
                    "test signature time is too far in the future",
                ));
            }
            response.created = created.clamp(response.created, now);
        } else {
            response.created = now;
        }
        Ok(Response::new(response))
    }

    async fn sign_digest(
        &self,
        request: Request<SignDigestRequest>,
    ) -> Result<Response<SignDigestResponse>, Status> {
        let fault = self.check_signing(&request)?;
        let input = request.into_inner();
        if input.key_id != self.fixture.params.key_id
            || input.fingerprint != self.fixture.params.fingerprint
            || fault == Fault::MissingKey
        {
            return Err(Status::failed_precondition("test signing key changed"));
        }
        if input.hash() != WireHash::Sha256 || input.digest.len() != 32 {
            return Err(Status::invalid_argument(
                "test signer requires a SHA-256 digest",
            ));
        }
        Ok(Response::new(SignDigestResponse {
            signature: self.sign_sha256(input.digest, fault, false).await?,
        }))
    }

    async fn sign_apk_v2_digest(
        &self,
        request: Request<SignApkV2DigestRequest>,
    ) -> Result<Response<SignApkV2DigestResponse>, Status> {
        let fault = self.check_signing(&request)?;
        let input = request.into_inner();
        if input.project.is_empty()
            || !matches!(input.purpose(), ApkV2Purpose::Package | ApkV2Purpose::Index)
            || input.sha256.len() != 32
        {
            return Err(Status::invalid_argument(
                "test APK signer requires a project, purpose, and SHA-256 digest",
            ));
        }
        if input.key_id != self.fixture.params.key_id
            || !input
                .fingerprint
                .eq_ignore_ascii_case(&self.fixture.params.fingerprint)
            || fault == Fault::MissingKey
        {
            return Err(Status::failed_precondition("test APK signing key changed"));
        }
        Ok(Response::new(SignApkV2DigestResponse {
            signature: self.sign_sha256(input.sha256, fault, true).await?,
        }))
    }

    async fn sign_pesign_digests(
        &self,
        request: Request<SignPesignDigestsRequest>,
    ) -> Result<Response<SignPesignDigestsResponse>, Status> {
        let fault = self.check_signing(&request)?;
        let input = request.into_inner();
        if input.project.is_empty()
            || input.job_id <= 0
            || input.job_attempt == 0
            || input.task_id <= 0
            || input.claim_attempt <= 0
            || input.cert_der_sha256.len() != 32
            || !(1..=64).contains(&input.sha256.len())
            || input.sha256.iter().any(|digest| digest.len() != 32)
        {
            return Err(Status::invalid_argument(
                "invalid test pesign claim or digest batch",
            ));
        }
        if input.key_id != self.fixture.params.key_id
            || input.fingerprint != self.fixture.params.fingerprint
            || fault == Fault::MissingKey
        {
            return Err(Status::failed_precondition(
                "test pesign signing key changed",
            ));
        }
        let mut signatures = Vec::with_capacity(input.sha256.len());
        for digest in input.sha256 {
            signatures.push(self.sign_sha256(digest, fault, true).await?);
        }
        Ok(Response::new(SignPesignDigestsResponse { signatures }))
    }

    async fn create_key(
        &self,
        request: Request<CreateKeyRequest>,
    ) -> Result<Response<CreateKeyResponse>, Status> {
        self.check(&request)?;
        Err(Status::unimplemented("test signer has a fixed fixture key"))
    }

    async fn extend_key(
        &self,
        request: Request<ExtendKeyRequest>,
    ) -> Result<Response<ExtendKeyResponse>, Status> {
        self.check(&request)?;
        Err(Status::unimplemented("test signer has a fixed fixture key"))
    }

    async fn delete_key(
        &self,
        request: Request<DeleteKeyRequest>,
    ) -> Result<Response<DeleteKeyResponse>, Status> {
        self.check(&request)?;
        Err(Status::unimplemented("test signer has a fixed fixture key"))
    }
}
