use std::collections::HashMap;

use obsr_model::types::Producer;
use sqlx::PgTransaction;
use sqlx::types::Json;

use super::{TransferError, TransferInput, TransferReceiptRef, evidence};
use crate::build::binaries::{BinaryFile, BinaryOrigin, BinaryRepository, PgBinaries};
use crate::build::jobs::ResultFile;
use crate::build::{BuildError, Target};
use crate::sign::SignedOutputs;

pub(super) type LoadedInput = (Vec<BinaryFile>, Vec<Option<TransferReceiptRef>>);

/// Rechecks selected files and retains their committed receipts for source-tree validation.
pub(super) async fn load_with_origins(
    tx: &mut PgTransaction<'_>,
    input: &TransferInput,
) -> Result<LoadedInput, TransferError> {
    let target = Target {
        repository_id: input.repository_id,
        arch: input.arch.clone(),
    };
    let producer = Producer::Package(input.producer.clone());
    let mut live: HashMap<_, _> = PgBinaries
        .list_package(tx, &target, &producer)
        .await?
        .into_iter()
        .map(|binary| (binary.id, binary.file))
        .collect();
    let mut files = Vec::with_capacity(input.files.len());
    for selected in &input.files {
        let file = live
            .remove(&selected.binary_id)
            .filter(|file| {
                file.filename == selected.filename
                    && file.sha256 == selected.sha256
                    && matches!(file.origin, BinaryOrigin::Job { .. })
            })
            .ok_or(TransferError::Conflict)?;
        files.push(file);
    }
    drop(live);

    // Committed transfers attest the exact live output rows, including any
    // changes from re-signing. Direct builds need a matching proof before
    // checking the winning attempt. Keep unmatched rows so they conflict.
    let origins = evidence::input_origins(tx, input, &files).await?;
    if origins.iter().all(Option::is_some) {
        return Ok((files, origins));
    }
    let ids: Vec<_> = input
        .files
        .iter()
        .zip(&origins)
        .map(|(file, origin)| origin.is_none().then_some(file.binary_id))
        .collect();
    let builds = sqlx::query_as::<_, BuildProof>(
        r#"WITH needs_build AS (
               SELECT proof.job_id, proof.job_attempt, array_agg(sel.position - 1) AS positions
               FROM unnest($1::bigint[]) WITH ORDINALITY AS sel(id, position)
               LEFT JOIN binaries b ON b.id = sel.id
               LEFT JOIN binary_provenance proof ON proof.binary_id = b.id
                   AND proof.repository_id = b.repository_id AND proof.arch = b.arch
                   AND proof.producer = b.package_name AND proof.package_id = $5
                   AND proof.sha256 = b.sha256 AND proof.size = b.size
                   AND proof.job_id = b.job_id AND proof.job_attempt = b.job_attempt
               WHERE sel.id IS NOT NULL
               GROUP BY proof.job_id, proof.job_attempt
           )
           SELECT n.positions, j.sign, j.manifest,
                  t.attempt AS sign_attempt, t.signed_outputs::text AS signed_outputs
           FROM needs_build n
           LEFT JOIN build_jobs j ON j.id = n.job_id AND j.attempt = n.job_attempt
               AND j.repository_id = $2 AND j.arch = $3 AND j.package_name = $4
               AND j.state = 'done' AND j.result = 'succeeded'
               AND EXISTS (
                   SELECT FROM source_revisions s
                   JOIN packages p ON p.id = s.package_id
                   JOIN repositories r ON r.project_id = p.project_id
                   WHERE s.id = $6 AND p.id = $5 AND r.id = j.repository_id
                     AND p.deleted_at IS NULL
                     AND (p.name = $4 OR starts_with($4, p.name || ':'))
                     AND j.rev = s.rev::text
                     AND (j.srcmd5 = s.srcmd5 OR EXISTS (
                         SELECT FROM source_tree_entries e
                         WHERE e.package_id = s.package_id AND e.srcmd5 = j.srcmd5
                           AND e.name IN ('/LOCAL', '/LSERVICE')
                           AND (e.md5 = s.srcmd5 OR (e.name = '/LOCAL' AND EXISTS (
                               SELECT FROM source_tree_entries service
                               WHERE service.package_id = e.package_id AND service.srcmd5 = e.md5
                                 AND service.name = '/LSERVICE' AND service.md5 = s.srcmd5
                           )))
                     ))
               )
           LEFT JOIN sign_tasks t ON t.job_id = j.id AND t.job_attempt = j.attempt
               AND t.state = 'succeeded' AND t.attempt > 0 AND t.key_fingerprint IS NOT NULL"#,
    )
    .bind(&ids)
    .bind(input.repository_id)
    .bind(input.arch.as_str())
    .bind(input.producer.as_str())
    .bind(input.package_id)
    .bind(input.revision_id)
    .fetch_all(&mut **tx)
    .await?;

    for row in builds {
        let (Some(sign), Some(Json(manifest))) = (row.sign, row.manifest) else {
            return Err(TransferError::Conflict);
        };
        let signed = winning_outputs(&manifest, sign, row.sign_attempt, row.signed_outputs)?;
        let legacy_rpm = sign && signed.is_none();
        let mut expected = HashMap::with_capacity(manifest.len());
        for original in &manifest {
            let name = basename(&original.name);
            // Arch signatures can only come from the winning signer, not from a worker.
            if is_arch_signature(name) {
                continue;
            }
            // The legacy signer replaced RPMs in place without recording the new digest.
            let content = if legacy_rpm && name.ends_with(".rpm") {
                None
            } else {
                Some((&original.sha256, original.size))
            };
            if expected.insert(name, content).is_some() {
                return Err(TransferError::Conflict);
            }
        }
        if let Some(signed) = &signed {
            for artifact in &signed.files {
                expected.insert(
                    basename(&artifact.name),
                    Some((&artifact.sha256, artifact.size)),
                );
            }
        }
        for position in row.positions {
            let position = usize::try_from(position).expect("position came from the input array");
            let file = &files[position];
            match expected.get(file.filename.as_str()) {
                Some(None) => {}
                Some(Some((sha256, size))) if file.sha256 == **sha256 && file.size == *size => {}
                _ => return Err(TransferError::Conflict),
            }
        }
    }
    Ok((files, origins))
}

#[derive(sqlx::FromRow)]
struct BuildProof {
    positions: Vec<i64>,
    sign: Option<bool>,
    manifest: Option<Json<Vec<ResultFile>>>,
    sign_attempt: Option<i32>,
    signed_outputs: Option<String>,
}

fn winning_outputs(
    manifest: &[ResultFile],
    sign: bool,
    attempt: Option<i32>,
    outputs: Option<String>,
) -> Result<Option<SignedOutputs>, BuildError> {
    use BuildError::InvalidSignedOutputs;

    if let Some(text) = outputs {
        let attempt = attempt.ok_or(InvalidSignedOutputs("missing winning signing attempt"))?;
        let outputs: SignedOutputs = serde_json::from_str(&text)
            .map_err(|_| InvalidSignedOutputs("malformed signing manifest"))?;
        outputs
            .validate(manifest, attempt)
            .map_err(InvalidSignedOutputs)?;
        Ok(Some(outputs))
    } else if SignedOutputs::requires_signing(manifest) {
        Err(InvalidSignedOutputs("missing signed files"))
    } else if sign && attempt.is_none() {
        Err(InvalidSignedOutputs("missing winning signing attempt"))
    } else {
        Ok(None)
    }
}

fn basename(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(_, basename)| basename)
}

fn is_arch_signature(name: &str) -> bool {
    name.strip_suffix(".sig")
        .and_then(|name| name.rsplit_once("pkg.tar."))
        .is_some_and(|(stem, compression)| {
            (stem.is_empty() || stem.ends_with('.')) && !compression.is_empty()
        })
}
