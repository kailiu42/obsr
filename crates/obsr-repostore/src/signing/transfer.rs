use anyhow::{Result, ensure};
use obsr_db::build::transfers::{OutputFile, Signature, TransferError};
use obsr_db::sign::{SignedFile, SignedFormat, SignedOutputs};
use obsr_filestore::{Volume, VolumePath};
use obsr_model::types::{ProjectName, Sha256};
use obsr_storage_client::sign::{SignClient, proto::SignatureType};

use crate::headers::lower_hex;

use super::outputs::{Source, write_arch_signature};
use super::select::{self, ARCH_SIGNATURE_SUFFIX, Artifact};
use super::steps::sign_private_rpm;

/// Signs a private replacement tree without creating a build job or touching live inputs.
pub(crate) async fn sign_transfer(
    volume: &Volume,
    package: &VolumePath,
    client: &SignClient,
    project: &ProjectName,
    policy_digest: &Sha256,
    outputs: &mut Vec<OutputFile>,
) -> Result<Signature> {
    let mut rpm_count = 0;
    let mut arch_count = 0;
    for file in &*outputs {
        match select::signing_input(file.filename.as_str())? {
            Artifact::Rpm => rpm_count += 1,
            Artifact::Arch => arch_count += 1,
            // A transfer does not carry the scheduled APK build config or the
            // APK winning-output contract. Never pass an embedded signature through.
            Artifact::Apk => return Err(TransferError::InvalidInput.into()),
            _ => {}
        }
    }
    ensure!(rpm_count + arch_count > 0, TransferError::InvalidInput);
    let key = client
        .prepare(project.as_str(), SignatureType::Binary, None)
        .await
        .map_err(super::steps::StepError::from)?;
    for file in outputs
        .iter_mut()
        .filter(|file| select::classify(file.filename.as_str()) == Artifact::Rpm)
    {
        let name = file.filename.as_str();
        let path = package.join(name)?;
        if let Some(info) = sign_private_rpm(volume, path, name, project, &key, client).await? {
            file.sha256 = lower_hex(&info.sha256).try_into()?;
            file.size = info.size;
        }
    }
    // Each new transfer attempt owns one private signing pass; retries read its saved receipt.
    const SIGN_ATTEMPT: i32 = 1;
    let signed_outputs = if arch_count == 0 {
        None
    } else {
        let mut manifest = Vec::with_capacity(arch_count);
        let mut signatures = Vec::with_capacity(arch_count);
        for file in outputs
            .iter()
            .filter(|file| select::classify(file.filename.as_str()) == Artifact::Arch)
        {
            let name = format!("{}{ARCH_SIGNATURE_SUFFIX}", file.filename);
            let source = Source::new(
                package.join(file.filename.as_str())?,
                file.size,
                &file.sha256,
            );
            let info =
                write_arch_signature(volume, &package.join(&name)?, source, key.clone(), client)
                    .await?;
            let sha256: Sha256 = lower_hex(&info.sha256).try_into()?;
            signatures.push(OutputFile {
                binary_id: file.binary_id,
                filename: name.as_str().try_into()?,
                size: info.size,
                sha256: sha256.clone(),
            });
            manifest.push(SignedFile {
                source_name: file.filename.to_string(),
                source_sha256: file.sha256.clone(),
                name,
                size: info.size,
                sha256,
            });
        }
        let result = SignedOutputs {
            version: 1,
            format: SignedFormat::Arch,
            sign_attempt: SIGN_ATTEMPT,
            files: manifest,
        };
        outputs.extend(signatures);
        Some(result)
    };
    let active = client
        .prepare(project.as_str(), SignatureType::Binary, Some(key.created()))
        .await
        .map_err(super::steps::StepError::from)?;
    ensure!(
        key.key_id() == active.key_id() && key.fingerprint() == active.fingerprint(),
        TransferError::Conflict,
    );
    Ok(Signature {
        policy_digest: policy_digest.clone(),
        fingerprint: key.fingerprint().to_owned(),
        sign_attempt: SIGN_ATTEMPT,
        signed_outputs,
    })
}
