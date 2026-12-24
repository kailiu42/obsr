use obsr_db::{
    build::{
        BuildError,
        jobs::{BuildJobRepository, BuildJobState, PgBuildJobs},
    },
    sign::{
        FollowupError, PesignBinding, PesignBindingError, PesignSignClaim, PgBuildFollowups,
        PgPesignBindings, PublicSigningKey, WrappedSecret,
    },
};
use obsr_model::types::{Attempt, JobId, MultibuildName, ProjectName};
use obsr_storage_client::sign::validate_bound_certificate;
use time::OffsetDateTime;
use tonic::Status;

use super::{SHA256_BYTES, SignPesignDigestsRequest, Signer, database_failure, repository_failure};

impl Signer {
    pub(super) async fn sign_pesign_batch(
        &self,
        request: SignPesignDigestsRequest,
    ) -> Result<Vec<Vec<u8>>, Status> {
        if !(1..=64).contains(&request.sha256.len())
            || request
                .sha256
                .iter()
                .any(|digest| digest.len() != SHA256_BYTES)
        {
            return Err(Status::invalid_argument("expected 1 to 64 SHA-256 digests"));
        }
        if request.job_id <= 0
            || request.job_attempt == 0
            || i32::try_from(request.job_attempt).is_err()
            || request.task_id <= 0
            || request.claim_attempt <= 0
            || request.key_id <= 0
            || request.fingerprint.is_empty()
        {
            return Err(Status::invalid_argument("invalid pesign signing identity"));
        }
        let project = ProjectName::try_from(request.project.as_str())
            .map_err(|_| Status::invalid_argument("invalid project name"))?;
        let claim = PesignSignClaim {
            job_id: JobId::new(request.job_id),
            job_attempt: Attempt::new(request.job_attempt),
            task_id: request.task_id,
            claim_attempt: request.claim_attempt,
        };
        let binding = PesignBinding {
            key_id: request.key_id,
            fingerprint: request.fingerprint,
            cert_der_sha256: request
                .cert_der_sha256
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("expected a SHA-256 certificate hash"))?,
        };
        let location = {
            let mut conn = self.db.pool().acquire().await.map_err(database_failure)?;
            PgBuildJobs
                .locate(&mut conn, claim.job_id)
                .await
                .map_err(|error| match error {
                    BuildError::Database(error) => database_failure(error),
                    _ => Status::internal("invalid stored pesign job"),
                })?
                .ok_or_else(claim_denied)?
        };
        if location.job.attempt != claim.job_attempt
            || location.state != BuildJobState::Signing
            || location.cancel_mode.is_some()
            || !self
                .pesign
                .allows(project.as_str(), location.package_name.as_str())
        {
            return Err(claim_denied());
        }

        let (public, secret) = self
            .load_pesign_key(claim, &project, &location.package_name, &binding)
            .await?;
        let digests = request.sha256;
        let signatures = self
            .private_keys
            .run(move |backend| {
                let unlocked = backend.unwrap_key(&public, &secret)?;
                digests
                    .iter()
                    .map(|digest| backend.sign_digest(&unlocked, digest))
                    .collect()
            })
            .await?;
        // The lease or certificate may have expired, or the binding changed, during crypto.
        self.load_pesign_key(claim, &project, &location.package_name, &binding)
            .await?;
        Ok(signatures)
    }

    async fn load_pesign_key(
        &self,
        claim: PesignSignClaim,
        project: &ProjectName,
        package: &MultibuildName,
        binding: &PesignBinding,
    ) -> Result<(PublicSigningKey, WrappedSecret), Status> {
        // The binding repository also authorizes repackage claims for ordinary RPM
        // signing. Raw digest signing is only valid before the handoff exists.
        if PgBuildFollowups::new(&self.db)
            .get(claim.job_id)
            .await
            .map_err(|error| match error {
                FollowupError::Database(error) => database_failure(error),
                _ => Status::internal("invalid stored pesign follow-up"),
            })?
            .is_some()
        {
            return Err(claim_denied());
        }
        let (public, secret) = PgPesignBindings::new(&self.db)
            .load_for_signing(claim, project, package, binding)
            .await
            .map_err(|error| match error {
                PesignBindingError::Fenced => claim_denied(),
                PesignBindingError::BindingMismatch | PesignBindingError::KeyUnavailable => {
                    Status::failed_precondition("bound pesign key or certificate is not usable")
                }
                PesignBindingError::Database(error) => database_failure(error),
                PesignBindingError::SigningKey(error) => repository_failure(error),
                _ => Status::internal("could not load bound pesign signing key"),
            })?;
        let pem = public.ssl_certificate.as_deref().ok_or_else(|| {
            Status::failed_precondition("the bound pesign certificate is missing")
        })?;
        validate_bound_certificate(pem, &binding.cert_der_sha256, OffsetDateTime::now_utc())
            .map_err(|error| Status::failed_precondition(error.to_string()))?;
        Ok((public, secret))
    }
}

fn claim_denied() -> Status {
    Status::permission_denied("pesign signing is not authorized for this claim")
}
