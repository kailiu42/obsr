use std::path::PathBuf;
use std::time::Duration;

use pgp::composed::{Deserializable as _, SignedPublicKey};
use pgp::types::KeyDetails as _;
use reqwest::header::{AUTHORIZATION, HeaderMap};
use tonic::metadata::MetadataMap;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

use crate::{ServiceToken, ServiceTokenError};

use super::openpgp::{Detached, SigParams};
use super::proto::sign_service_client::SignServiceClient;
use super::proto::{
    ApkV2Purpose, CreateKeyRequest, CreateKeyResponse, DeleteKeyRequest, DeleteKeyResponse,
    ExtendKeyRequest, ExtendKeyResponse, PrepareSignatureRequest, SignApkV2DigestRequest,
    SignDigestRequest, SignatureType,
};
use super::{SignPesignDigestsRequest, apk};

/// Mount path for the service-account token projected for the signer audience.
pub const DEFAULT_SIGNER_TOKEN_PATH: &str = "/var/run/secrets/obsr/signer/token";

/// Authenticated client for the internal signer service.
#[derive(Clone, Debug)]
pub struct SignClient {
    rpc: SignServiceClient<Channel>,
    token: ServiceToken,
}

impl SignClient {
    /// Creates a lazy channel; the projected token is read again for each RPC.
    ///
    /// # Errors
    ///
    /// Returns a transport error for an invalid endpoint.
    ///
    /// # Panics
    ///
    /// Must be called from a Tokio runtime.
    pub fn new(endpoint: &str, token_path: PathBuf) -> Result<Self, tonic::transport::Error> {
        let channel = Endpoint::from_shared(endpoint.to_owned())?
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .connect_lazy();
        Ok(Self {
            rpc: SignServiceClient::new(channel),
            token: ServiceToken::new(token_path),
        })
    }

    /// Resolves the signing key and validates its identity and signature parameters.
    ///
    /// # Errors
    ///
    /// Returns a gRPC error when the key cannot be resolved or its parameters are invalid.
    pub async fn prepare(
        &self,
        project: &str,
        kind: SignatureType,
        created: Option<u32>,
    ) -> Result<Detached<SigParams>, Status> {
        let request = self
            .authenticated(PrepareSignatureRequest {
                project: project.to_owned(),
                r#type: kind.into(),
                created,
            })
            .await?;
        let response = self
            .rpc
            .clone()
            .prepare_signature(request)
            .await?
            .into_inner();
        Detached::from_prepared(kind, response)
    }

    /// Signs the SHA-256 digest of an original APK v2 compressed control or index member.
    ///
    /// The service checks that `key` still belongs to the project's effective signing identity.
    ///
    /// # Errors
    ///
    /// Returns a gRPC error on refusal or transport failure, or if the signature fails verification.
    pub async fn sign_apk_v2_digest(
        &self,
        project: &str,
        key: &Detached<SigParams>,
        purpose: ApkV2Purpose,
        sha256: [u8; 32],
    ) -> Result<Vec<u8>, Status> {
        let request = self
            .authenticated(SignApkV2DigestRequest {
                project: project.to_owned(),
                key_id: key.key_id(),
                fingerprint: key.fingerprint().to_owned(),
                purpose: purpose.into(),
                sha256: sha256.to_vec(),
            })
            .await?;
        let signature = self
            .rpc
            .clone()
            .sign_apk_v2_digest(request)
            .await?
            .into_inner()
            .signature;
        apk::verify_signature(apk::rsa_key(key.public_key())?, &sha256, &signature)?;
        Ok(signature)
    }

    /// Signs an ordered batch of pesign SHA-256 digests for a live first-round signing claim.
    ///
    /// The caller supplies the OpenPGP public key previously checked against the binding.
    ///
    /// # Errors
    ///
    /// Returns an error on refusal, transport failure, or any missing or invalid signature.
    pub async fn sign_pesign_digests(
        &self,
        request: SignPesignDigestsRequest,
        armored_public_key: &str,
    ) -> Result<Vec<Vec<u8>>, Status> {
        if !(1..=64).contains(&request.sha256.len()) {
            return Err(Status::invalid_argument("expected 1 to 64 pesign digests"));
        }
        // Keep only the fixed-size prehashes needed to verify the response in request order.
        let digests = request
            .sha256
            .iter()
            .map(|digest| {
                <[u8; 32]>::try_from(digest.as_slice())
                    .map_err(|_| Status::invalid_argument("expected a SHA-256 digest"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (cert, _) = SignedPublicKey::from_armor_single(armored_public_key.as_bytes())
            .map_err(|_| Status::data_loss("invalid pesign public key"))?;
        if !cert
            .fingerprint()
            .to_string()
            .eq_ignore_ascii_case(&request.fingerprint)
        {
            return Err(Status::data_loss("pesign public key fingerprint mismatch"));
        }
        let rsa = apk::rsa_key(&cert)?;
        let request = self.authenticated(request).await?;
        let signatures = self
            .rpc
            .clone()
            .sign_pesign_digests(request)
            .await?
            .into_inner()
            .signatures;
        if signatures.len() != digests.len() {
            return Err(Status::data_loss("incorrect pesign signature count"));
        }
        for (digest, signature) in digests.iter().zip(&signatures) {
            apk::verify_signature(rsa, digest, signature)?;
        }
        Ok(signatures)
    }

    /// Generates a project signing key, replacing any current key owned by the project.
    ///
    /// # Errors
    ///
    /// Returns a gRPC error when the caller is not a key administrator or the operation fails.
    pub async fn create_key(
        &self,
        project: &str,
        expire_days: Option<u32>,
    ) -> Result<CreateKeyResponse, Status> {
        let request = self
            .authenticated(CreateKeyRequest {
                project: project.to_owned(),
                expire_days,
            })
            .await?;
        Ok(self.rpc.clone().create_key(request).await?.into_inner())
    }

    /// Extends the lifetime of the project's own key, without modifying inherited keys.
    ///
    /// # Errors
    ///
    /// Returns a gRPC error when the caller is not a key administrator or the operation fails.
    pub async fn extend_key(
        &self,
        project: &str,
        days: Option<u32>,
    ) -> Result<ExtendKeyResponse, Status> {
        let request = self
            .authenticated(ExtendKeyRequest {
                project: project.to_owned(),
                days,
            })
            .await?;
        Ok(self.rpc.clone().extend_key(request).await?.into_inner())
    }

    /// Retires only the project's own key, leaving inherited and global keys untouched.
    ///
    /// An existing project with no active key of its own returns an empty response.
    ///
    /// # Errors
    ///
    /// Returns a gRPC error when the caller is not a key administrator or the operation fails.
    pub async fn delete_key(&self, project: &str) -> Result<DeleteKeyResponse, Status> {
        let request = self
            .authenticated(DeleteKeyRequest {
                project: project.to_owned(),
            })
            .await?;
        Ok(self.rpc.clone().delete_key(request).await?.into_inner())
    }

    pub(super) async fn sign_digest(&self, request: SignDigestRequest) -> Result<Vec<u8>, Status> {
        let request = self.authenticated(request).await?;
        Ok(self
            .rpc
            .clone()
            .sign_digest(request)
            .await?
            .into_inner()
            .signature)
    }

    async fn authenticated<T>(&self, message: T) -> Result<Request<T>, Status> {
        let authorization = self.token.authorization().await.map_err(|err| match err {
            ServiceTokenError::Read(_) => {
                Status::unavailable("could not read projected signer token")
            }
            ServiceTokenError::Invalid => Status::unauthenticated("invalid projected signer token"),
        })?;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, authorization);
        let mut request = Request::new(message);
        *request.metadata_mut() = MetadataMap::from_headers(headers);
        Ok(request)
    }
}
