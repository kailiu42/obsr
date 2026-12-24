//! Private first-round sidecars and final RPM identity checks.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_db::lease::Claim;
use obsr_db::sign::{
    BuildFollowup, FollowupError, FollowupFile, FollowupManifest, FollowupState, PesignBinding,
    PesignBindingError, PesignSignClaim, PgBuildFollowups, PgPesignBindings, PgSigningKeys,
    PublicSigningKey, SignTask, SigningKeyRepository as _,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectInfo, Volume, VolumePath};
use obsr_model::types::{Md5, MultibuildName, ProjectName};
use obsr_storage_client::sign::{SignClient, SignPesignDigestsRequest};
use sha2::{Digest as _, Sha256};
use tonic::{Code, Status};

use crate::Repostore;
use crate::headers::lower_hex;

use super::breaker::Observation;
use super::pesign::{self, Limits, Member};
use super::rpm::RpmFile;
use super::select::{self, Artifact, Batch, PESIGN_MD5_METADATA, PESIGN_REQUEST_SUFFIX, basename};
use super::steps::{SealedInputs, StepError, sealed_error};

pub(super) enum Phase {
    Ordinary,
    Source(PesignBinding),
    Final(Box<BuildFollowup>),
}

impl Phase {
    pub(super) async fn get(
        store: &Repostore,
        claim: &Claim<SignTask>,
        project: &ProjectName,
        package: &MultibuildName,
        batch: Batch,
    ) -> Result<Self, StepError> {
        let allowed = store
            .state
            .pesign
            .allows(project.as_str(), package.as_str());
        let binding = PgPesignBindings::new(&store.state.db)
            .expected_for_signing(claim.into(), project, package)
            .await
            .map_err(binding_error)?;
        let source_batch = matches!(batch, Batch::Pesign);
        match binding {
            None if allowed || source_batch => Err(StepError::permanent(
                "pesign requires an authorized certificate binding",
            )),
            None => Ok(Self::Ordinary),
            Some(_) if !allowed => Err(StepError::permanent(
                "pesign policy does not allow this job",
            )),
            Some(binding) => {
                let followups = PgBuildFollowups::new(&store.state.db);
                match followups
                    .get(claim.item.job_id)
                    .await
                    .map_err(StepError::retry)?
                {
                    None if source_batch => Ok(Self::Source(binding)),
                    Some(followup)
                        if matches!(batch, Batch::Embedded)
                            && followup.source_attempt < claim.item.job_attempt
                            && followup.state == FollowupState::Active
                            && followup.binding == binding =>
                    {
                        Ok(Self::Final(Box::new(followup)))
                    }
                    _ => Err(StepError::permanent(
                        "missing or recursive pesign follow-up inputs",
                    )),
                }
            }
        }
    }
}

fn binding_error(error: PesignBindingError) -> StepError {
    match error {
        PesignBindingError::BindingMismatch | PesignBindingError::KeyUnavailable => {
            StepError::permanent(error.to_string())
        }
        _ => StepError::retry(error),
    }
}

pub(super) fn handoff_error(error: FollowupError) -> StepError {
    match error {
        FollowupError::Binding(error) => binding_error(error),
        FollowupError::AttemptLimit | FollowupError::InvalidInput(_) => {
            StepError::permanent(error.to_string())
        }
        _ => StepError::retry(error),
    }
}

/// Recheck the current public identity without giving repostore access to the key envelope.
pub(super) async fn check_key(
    store: &Repostore,
    binding: &PesignBinding,
) -> Result<PublicSigningKey, StepError> {
    let mut conn = store
        .state
        .db
        .pool()
        .acquire()
        .await
        .map_err(StepError::retry)?;
    let key = PgSigningKeys
        .public_key(&mut conn, binding.key_id)
        .await
        .map_err(StepError::retry)?;
    verify_bound_key(key, binding)
}

pub(crate) fn verify_bound_key(
    key: Option<PublicSigningKey>,
    binding: &PesignBinding,
) -> Result<PublicSigningKey, StepError> {
    let key = key
        .filter(|key| {
            key.id == binding.key_id
                && key.fingerprint == binding.fingerprint
                && key.project_id.is_some()
                && key.algorithm == "RSA"
                && key.retired_at.is_none()
                && key
                    .expires_at
                    .is_none_or(|expiry| expiry > time::OffsetDateTime::now_utc())
        })
        .ok_or_else(|| StepError::permanent("the bound pesign key is no longer active"))?;
    let digest = key.ssl_certificate.as_deref().and_then(certificate_digest);
    if digest != Some(binding.cert_der_sha256) {
        return Err(StepError::permanent("the bound pesign certificate changed"));
    }
    Ok(key)
}

fn certificate_digest(pem: &str) -> Option<[u8; 32]> {
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")?
        .strip_suffix("-----END CERTIFICATE-----")?;
    let encoded: Vec<_> = body.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    Some(Sha256::digest(STANDARD.decode(encoded).ok()?).into())
}

struct Archive {
    name: String,
    members: Vec<Member>,
}

pub(super) async fn write_sidecars(
    store: &Repostore,
    claim: &Claim<SignTask>,
    client: &SignClient,
    inputs: SealedInputs,
    binding: &PesignBinding,
    observation: &mut Observation,
    stopped: impl Fn() -> bool,
) -> Result<Option<FollowupManifest>, StepError> {
    let volume = &store.state.volume;
    let job = claim.item;
    let claim = PesignSignClaim::from(claim);
    let mut limits = Limits::default();
    let mut archives = Vec::new();
    let mut originals = Vec::with_capacity(inputs.files.len());
    let mut md5 = BTreeMap::new();
    for file in inputs.files {
        if stopped() {
            return Ok(None);
        }
        let path = RepoLayout::job_file(job.job_id, job.job_attempt, &file.name)?;
        let name = basename(&file.name);
        if name.ends_with(PESIGN_REQUEST_SUFFIX) {
            let reader = volume
                .open_object(&path)
                .await
                .map_err(|error| sealed_error(error, name))?;
            if reader.len() != file.size {
                return Err(StepError::permanent("sealed pesign request size differs"));
            }
            let mut digest = [0; 32];
            hex::decode_to_slice(file.sha256.as_str(), &mut digest).map_err(StepError::retry)?;
            let Some(members) = pesign::inspect(
                tokio::fs::File::from_std(reader.into_file()),
                file.size,
                digest,
                &mut limits,
                &stopped,
            )
            .await?
            else {
                return Ok(None);
            };
            archives.push(Archive {
                name: format!("{name}.sig"),
                members,
            });
        } else if select::classify(name) == Artifact::Rpm {
            read_rpm(volume, &path, Some(file.size)).await?.identity()?;
        }
        md5.insert(name.to_owned(), file.md5);
        originals.push(FollowupFile {
            name: file.name,
            volume_ref: path.as_str().to_owned(),
            size: file.size,
            sha256: file.sha256,
        });
    }
    let key = check_key(store, binding).await?;
    // No key operation happens until all request archives pass sealed validation.
    let mut signatures = Vec::with_capacity(archives.len());
    let mut bytes = Vec::new();
    for archive in archives {
        let destination = RepoLayout::signed_file(
            job.job_id,
            job.job_attempt,
            claim.claim_attempt,
            &archive.name,
        )?;
        let mut writer = volume.writer().await?;
        let mut inode = 0;
        for members in archive.members.chunks(64) {
            if stopped() {
                return Ok(None);
            }
            let request = SignPesignDigestsRequest {
                project: inputs.project.as_str().to_owned(),
                job_id: job.job_id.get(),
                job_attempt: job.job_attempt.get(),
                task_id: claim.task_id,
                claim_attempt: claim.claim_attempt,
                key_id: binding.key_id,
                fingerprint: binding.fingerprint.clone(),
                cert_der_sha256: binding.cert_der_sha256.to_vec(),
                sha256: members
                    .iter()
                    .map(|member| member.digest.to_vec())
                    .collect(),
            };
            let result = client
                .sign_pesign_digests(request, &key.public_key)
                .await
                .map_err(rpc_error);
            if !matches!(result, Err(StepError::Unavailable { .. })) {
                *observation = Observation::Responded;
            }
            for (member, signature) in members.iter().zip(result?) {
                inode += 1;
                pesign::append(&mut bytes, member, &signature, inode);
            }
            writer.write_chunk(&bytes).await?;
            bytes.clear();
        }
        if stopped() {
            return Ok(None);
        }
        pesign::finish(&mut bytes);
        writer.write_chunk(&bytes).await?;
        bytes.clear();
        let info = writer
            .commit_new_verified(&destination, |_| Ok::<_, StepError>(()))
            .await?;
        md5.insert(archive.name.clone(), md5_hex(info));
        signatures.push(FollowupFile {
            name: archive.name,
            volume_ref: destination.as_str().to_owned(),
            size: info.size,
            sha256: lower_hex(&info.sha256)
                .try_into()
                .map_err(StepError::retry)?,
        });
    }
    if stopped() {
        return Ok(None);
    }
    let path = RepoLayout::signed_file(
        job.job_id,
        job.job_attempt,
        claim.claim_attempt,
        PESIGN_MD5_METADATA,
    )?;
    let mut writer = volume.writer().await?;
    writer
        .write_bytes(serde_json::to_vec(&md5).map_err(StepError::retry)?.into())
        .await?;
    writer
        .commit_new_verified(&path, |_| Ok::<_, StepError>(()))
        .await?;
    volume
        .sync_tree(&RepoLayout::signed_attempt(
            job.job_id,
            job.job_attempt,
            claim.claim_attempt,
        )?)
        .await?;
    Ok(Some(FollowupManifest {
        version: 1,
        originals,
        signatures,
    }))
}

fn rpc_error(error: Status) -> StepError {
    match error.code() {
        Code::PermissionDenied
        | Code::Unauthenticated
        | Code::FailedPrecondition
        | Code::DataLoss => {
            StepError::permanent(format!("pesign signing refused: {:?}", error.code()))
        }
        _ => error.into(),
    }
}

fn md5_hex(info: ObjectInfo) -> Md5 {
    lower_hex(&info.md5)
        .try_into()
        .expect("encoded MD5 is valid")
}

pub(super) async fn validate_final(
    volume: &Volume,
    claim: &Claim<SignTask>,
    followup: &BuildFollowup,
    files: &[obsr_storage_client::v1::CommitFile],
    stopped: impl Fn() -> bool,
) -> Result<bool, StepError> {
    let mut expected: BTreeMap<_, _> = followup
        .manifest
        .originals
        .iter()
        .filter(|file| file.name.ends_with(".rpm"))
        .map(|file| (basename(&file.name), file))
        .collect();
    for file in files {
        if stopped() {
            return Ok(false);
        }
        if select::final_artifact(&file.name)? != Artifact::Rpm {
            continue;
        }
        let name = basename(&file.name);
        let source = expected
            .remove(name)
            .ok_or_else(|| StepError::permanent(format!("unexpected final pesign RPM: {name}")))?;
        let job = claim.item;
        let before = RepoLayout::job_file(job.job_id, followup.source_attempt, &source.name)?;
        if before.as_str() != source.volume_ref {
            return Err(StepError::permanent(
                "invalid original pesign RPM volume reference",
            ));
        }
        let after = RepoLayout::job_file(job.job_id, job.job_attempt, &file.name)?;
        let before = read_rpm(volume, &before, Some(source.size)).await?;
        // A resumed final signing claim may already have replaced the signature header.
        let after = read_rpm(volume, &after, None).await?;
        if before.identity()? != after.identity()? {
            return Err(StepError::permanent(format!(
                "final pesign RPM identity differs: {name}"
            )));
        }
    }
    if !expected.is_empty() {
        return Err(StepError::permanent(
            "required final pesign RPMs are missing",
        ));
    }
    Ok(true)
}

async fn read_rpm(
    volume: &Volume,
    path: &VolumePath,
    expected: Option<u64>,
) -> Result<RpmFile, StepError> {
    let reader = volume
        .open_object(path)
        .await
        .map_err(|e| sealed_error(e, path.as_str()))?;
    let size = reader.len();
    if expected.is_some_and(|expected| expected != size) {
        return Err(StepError::permanent(
            "sealed original pesign RPM size differs",
        ));
    }
    tokio::task::spawn_blocking(move || RpmFile::read(reader.into_file(), size))
        .await
        .map_err(StepError::retry)?
}
