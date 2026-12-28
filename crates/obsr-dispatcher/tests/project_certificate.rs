#![cfg(feature = "testing")]

mod common;

use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::{Fixture, Replica, assign};
use obsr_db::build::jobs::{BuildJobRepository, NewBuildJob, PgBuildJobs};
use obsr_db::build::resolve_target;
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_dispatcher::testing::{OTHER_WORKER_BEARER, WORKER_BEARER, rpc_request, settings};
use obsr_dispatcher::{Clock, pesign_preflight};
use obsr_model::types::Prpa;
use obsr_proto::MAX_PROJECT_CERTIFICATE_PEM_BYTES;
use obsr_proto::worker::v1::{AssignJob, ProjectCertificateGetRequest, ProjectPublicKeyGetRequest};
use pgp::composed::{SignedKeyDetails, SignedPublicKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::PublicKey;
use pgp::types::{KeyDetails, KeyVersion, PublicParams, RsaPublicParams, Timestamp};
use rcgen::{BasicConstraints, Certificate, CertificateParams, CustomExtension, DnType, IsCa};
use rcgen::{KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256};
use rsa::BoxedUint;
use serde_json::{json, to_value};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};
use tonic::{Code, Status};
use x509_parser::{prelude::FromDer, public_key::RSAPublicKey};

struct SigningKey {
    pair: KeyPair,
    armor: String,
    fingerprint: String,
}

impl SigningKey {
    fn new(now: OffsetDateTime) -> anyhow::Result<Self> {
        let pair = KeyPair::generate_for(&PKCS_RSA_SHA256)?;
        let (_, public) = RSAPublicKey::from_der(pair.public_key_raw())
            .map_err(|_| anyhow::anyhow!("fixture RSA public key must parse"))?;
        let integer = |bytes: &[u8]| {
            BoxedUint::from_be_slice_vartime(bytes.strip_prefix(&[0]).unwrap_or(bytes))
        };
        let rsa = rsa::PublicKey::new(integer(public.modulus), integer(public.exponent))?;
        let primary = PublicKey::new(
            KeyVersion::V4,
            PublicKeyAlgorithm::RSA,
            Timestamp::from_secs(u32::try_from(now.unix_timestamp())?),
            None,
            PublicParams::RSA(RsaPublicParams::from(rsa)),
        )?;
        let fingerprint = hex::encode_upper(primary.fingerprint().as_bytes());
        // The gateway reads only the stored primary public packet.
        let details = SignedKeyDetails::new(vec![], vec![], vec![], vec![]);
        let armor =
            SignedPublicKey::new(primary, details, vec![]).to_armored_string(Default::default())?;
        Ok(Self {
            pair,
            armor,
            fingerprint,
        })
    }

    fn certificate(&self, params: &CertificateParams) -> anyhow::Result<Certificate> {
        Ok(params.self_signed(&self.pair)?)
    }

    async fn install(
        &self,
        fixture: &Fixture,
        scope: Option<i64>,
        pem: Option<&str>,
        expires_at: Option<OffsetDateTime>,
    ) -> anyhow::Result<()> {
        let mut tx = fixture.db().pool().begin().await?;
        PgSigningKeys
            .create_or_replace(
                &mut tx,
                scope,
                &NewSigningKey {
                    fingerprint: &self.fingerprint,
                    algorithm: "RSA",
                    key_size: 2048,
                    user_id: "fixture",
                    public_key: &self.armor,
                    ssl_certificate: pem,
                    expires_at,
                },
                &WrappedSecret::new("fixture-kek".into(), b"wrapped fixture key".to_vec()),
            )
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

fn certificate_params(name: &str, now: OffsetDateTime) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::new()).expect("fixture certificate parameters");
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(1);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.distinguished_name.push(DnType::CommonName, name);
    params
}

#[tokio::test]
async fn pesign_preflight_reports_only_valid_active_own_material() -> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let db = fixture.db();
    let ancestor = "Test".parse()?;
    let child = "Test:Preflight".parse()?;
    let mut tx = db.pool().begin().await?;
    let parent = PgProjects
        .get_by_name(&mut tx, &ancestor)
        .await?
        .context("fixture ancestor not found")?;
    let project = PgProjects.create(&mut tx, &child).await?;
    tx.commit().await?;

    let preflight = || pesign_preflight(db, &child);
    let missing = json!({"status": "missing-own-key"});
    assert_eq!(to_value(preflight().await?)?, missing);

    let now = fixture.clock.now();
    let mut key = SigningKey::new(now)?;
    let cert = key.certificate(&certificate_params("preflight", now))?;
    let pem = cert.pem();
    key.install(&fixture, None, Some(&pem), None).await?;
    assert_eq!(to_value(preflight().await?)?, missing, "global key");
    assert_eq!(
        pesign_preflight(db, &"Test:Missing".parse()?)
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    key.install(&fixture, Some(parent.id), Some(&pem), None)
        .await?;
    assert_eq!(to_value(preflight().await?)?, missing, "inherited key");

    let own = Some(project.id);
    key.install(&fixture, own, None, Some(now)).await?;
    assert_eq!(
        preflight().await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    let fingerprint = std::mem::replace(&mut key.fingerprint, "00".repeat(20));
    key.install(&fixture, own, None, None).await?;
    assert_eq!(
        preflight().await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    key.fingerprint = fingerprint;
    key.install(&fixture, own, None, None).await?;
    assert_eq!(
        to_value(preflight().await?)?,
        json!({"status": "missing-certificate", "fingerprint": key.fingerprint})
    );

    let mismatched = SigningKey::new(now)?
        .certificate(&certificate_params("different key", now))?
        .pem();
    key.install(&fixture, own, Some(&mismatched), None).await?;
    assert_eq!(
        preflight().await.unwrap_err().message(),
        "effective project signing certificate does not match the signing key"
    );
    key.install(&fixture, own, Some(&pem), None).await?;
    assert_eq!(
        to_value(preflight().await?)?,
        json!({
            "status": "ready",
            "fingerprint": key.fingerprint,
            "certificate_sha256": hex::encode(Sha256::digest(cert.der())),
        })
    );

    let mut tx = db.pool().begin().await?;
    PgSigningKeys
        .retire_project_key(&mut tx, project.id)
        .await?
        .context("retire the project's key")?;
    tx.commit().await?;
    assert_eq!(to_value(preflight().await?)?, missing, "retired own key");

    fixture.close().await;
    Ok(())
}

async fn request(
    replica: &Replica,
    job_id: u64,
    attempt: u32,
    bearer: &str,
    token: Option<&str>,
) -> Result<Vec<u8>, Status> {
    let body = ProjectCertificateGetRequest { job_id, attempt };
    let request = rpc_request(body, bearer, token).expect("valid gRPC metadata fixture");
    replica
        .certificates()
        .get(request)
        .await
        .map(|response| response.into_inner().certificate_pem)
}

async fn certificate(replica: &Replica, job: &AssignJob) -> Result<Vec<u8>, Status> {
    request(
        replica,
        job.job_id,
        job.attempt,
        WORKER_BEARER,
        Some(&job.capability_token),
    )
    .await
}

async fn seed_linked_target(fixture: &Fixture, sign: bool) -> anyhow::Result<(i64, i64, i64)> {
    let prpa: Prpa = "Test:Target/standard/x86_64".parse()?;
    let mut tx = fixture.db().pool().begin().await?;
    let ancestor = PgProjects
        .get_by_name(&mut tx, &"Test".parse()?)
        .await?
        .context("fixture ancestor not found")?;
    let project = PgProjects.create(&mut tx, prpa.project()).await?;
    let source = PgProjects.create(&mut tx, &"Source".parse()?).await?;
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: prpa.repository().clone(),
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: Vec::new(),
                        architectures: vec![prpa.arch().clone()],
                    }],
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await?;
    let target = resolve_target(&mut tx, &prpa)
        .await?
        .context("fixture target not found")?;
    let srcmd5 = "0123456789abcdef0123456789abcdef";
    let buildinfo = format!(
        r#"<buildinfo project="Test:Target" repository="standard" package="linked"><project>Source</project><arch>x86_64</arch><srcmd5>{srcmd5}</srcmd5><file>linked.spec</file></buildinfo>"#
    );
    PgBuildJobs
        .create(
            &mut tx,
            &fixture.jobs.epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target: &target,
                package_name: &"linked".parse()?,
                job_name: "linked",
                srcmd5: &srcmd5.parse()?,
                verifymd5: None,
                meta: "abc\n",
                meta_md5: &"900150983cd24fb0d6963f7d28e17f72".parse()?,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo: &buildinfo,
                sign,
                dispatch_score: 0.0,
            },
        )
        .await?;
    tx.commit().await?;
    Ok((project.id, ancestor.id, source.id))
}

#[tokio::test]
async fn selects_target_inheritance_on_every_call_and_enforces_worker_binding() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await;
    let (target, ancestor, source) = seed_linked_target(&fixture, false).await?;
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker("certificate-worker", 1).await;
    let job = assign(&mut worker).await;
    let now = fixture.clock.now();
    let first = SigningKey::new(now)?;
    let second = SigningKey::new(now)?;
    let source_pem = second
        .certificate(&certificate_params("source", now))?
        .pem();
    second
        .install(&fixture, Some(source), Some(&source_pem), None)
        .await?;

    let missing = certificate(&replica, &job)
        .await
        .expect_err("the linked source must not supply the target's certificate");
    assert_eq!(missing.code(), Code::NotFound);
    assert_eq!(missing.message(), "no effective project signing key");

    let global = first.certificate(&certificate_params("global", now))?.pem();
    first.install(&fixture, None, Some(&global), None).await?;
    assert_eq!(certificate(&replica, &job).await?, global.as_bytes());

    let inherited = first
        .certificate(&certificate_params("ancestor", now))?
        .pem();
    first
        .install(&fixture, Some(ancestor), Some(&inherited), None)
        .await?;
    assert_eq!(certificate(&replica, &job).await?, inherited.as_bytes());

    let own = first.certificate(&certificate_params("target", now))?.pem();
    first
        .install(&fixture, Some(target), Some(&own), None)
        .await?;
    assert_eq!(certificate(&replica, &job).await?, own.as_bytes());
    let rotated = second
        .certificate(&certificate_params("rotated", now))?
        .pem();
    second
        .install(&fixture, Some(target), Some(&rotated), None)
        .await?;
    assert_eq!(certificate(&replica, &job).await?, rotated.as_bytes());

    for (job_id, attempt, bearer, token, code) in [
        (
            job.job_id,
            job.attempt,
            OTHER_WORKER_BEARER,
            Some(job.capability_token.as_str()),
            Code::PermissionDenied,
        ),
        (
            job.job_id,
            job.attempt + 1,
            WORKER_BEARER,
            Some(job.capability_token.as_str()),
            Code::PermissionDenied,
        ),
        (
            job.job_id + 1,
            job.attempt,
            WORKER_BEARER,
            Some(job.capability_token.as_str()),
            Code::PermissionDenied,
        ),
        (
            job.job_id,
            job.attempt,
            WORKER_BEARER,
            None,
            Code::Unauthenticated,
        ),
    ] {
        let denied = request(&replica, job_id, attempt, bearer, token)
            .await
            .expect_err("an unauthorized request must not return the certificate");
        assert_eq!(denied.code(), code);
        let denied = replica
            .project_public_key()
            .get(rpc_request(
                ProjectPublicKeyGetRequest { job_id, attempt },
                bearer,
                token,
            )?)
            .await
            .expect_err("an unauthorized request must not return the public key");
        assert_eq!(denied.code(), code);
    }

    for (id, effective_pem) in [(target, &inherited), (ancestor, &global)] {
        let mut tx = fixture.db().pool().begin().await?;
        PgSigningKeys
            .retire_project_key(&mut tx, id)
            .await?
            .context("delete the effective project key")?;
        tx.commit().await?;
        assert_eq!(certificate(&replica, &job).await?, effective_pem.as_bytes());
    }

    drop((worker, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn allowed_rpm_rejects_inherited_certificate_and_key_rotation_after_binding()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let (target, ancestor, _) = seed_linked_target(&fixture, true).await?;
    let mut settings = settings();
    settings.pesign = serde_json::from_value(serde_json::json!({
        "allowed_packages": [{"project": "Test:Target", "package": "linked"}]
    }))?;
    let replica = fixture.replica_with(fixture.db().clone(), settings).await;
    let mut worker = replica.worker("pesign-certificate-worker", 1).await;
    let job = assign(&mut worker).await;
    let now = fixture.clock.now();
    let first = SigningKey::new(now)?;
    let second = SigningKey::new(now)?;
    let ancestor_pem = first
        .certificate(&certificate_params("ancestor", now))?
        .pem();
    first
        .install(&fixture, Some(ancestor), Some(&ancestor_pem), None)
        .await?;
    assert_eq!(
        certificate(&replica, &job).await.unwrap_err().code(),
        Code::FailedPrecondition
    );

    let own_pem = first.certificate(&certificate_params("target", now))?.pem();
    first
        .install(&fixture, Some(target), Some(&own_pem), None)
        .await?;
    assert_eq!(certificate(&replica, &job).await?, own_pem.as_bytes());
    assert_eq!(certificate(&replica, &job).await?, own_pem.as_bytes());

    let rotated = second
        .certificate(&certificate_params("rotated", now))?
        .pem();
    second
        .install(&fixture, Some(target), Some(&rotated), None)
        .await?;
    assert_eq!(
        certificate(&replica, &job).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    drop((worker, replica));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn rejects_bad_effective_material_without_falling_back_to_global() -> anyhow::Result<()> {
    let fixture = Fixture::start().await;
    let (target, _, _) = seed_linked_target(&fixture, false).await?;
    let replica = fixture.replica(None).await;
    let mut worker = replica.worker("certificate-worker", 1).await;
    let job = assign(&mut worker).await;
    let now = fixture.clock.now();
    let pgp = SigningKey::new(now)?;
    let params = certificate_params("fixture", now);
    let valid = pgp.certificate(&params)?;
    let pem = valid.pem();
    pgp.install(&fixture, None, Some(&pem), None).await?;
    pgp.install(&fixture, Some(target), None, None).await?;
    let absent = certificate(&replica, &job)
        .await
        .expect_err("the valid global certificate must not mask missing effective material");
    assert_eq!(absent.code(), Code::NotFound);
    assert_eq!(
        absent.message(),
        "effective project signing key has no certificate"
    );

    pgp.install(&fixture, Some(target), Some(&pem), Some(now))
        .await?;
    let expired_key = certificate(&replica, &job)
        .await
        .expect_err("a valid certificate must not mask expiry of its signing key");
    assert_eq!(expired_key.code(), Code::Internal);
    assert_eq!(
        expired_key.message(),
        "effective project signing key has expired"
    );

    let mismatched = SigningKey::new(now)?.certificate(&params)?.pem();
    let mut expired = params.clone();
    expired.not_after = now - Duration::hours(1);
    let expired = pgp.certificate(&expired)?.pem();
    let mut future = params.clone();
    future.not_before = now + Duration::hours(1);
    let future = pgp.certificate(&future)?.pem();
    let mut ca = params.clone();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = pgp.certificate(&ca)?.pem();
    let mut no_sign = params.clone();
    no_sign.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
    let no_sign = pgp.certificate(&no_sign)?.pem();
    let mut large = params.clone();
    large
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 99999, 1],
            vec![0; MAX_PROJECT_CERTIFICATE_PEM_BYTES],
        ));
    let large = pgp.certificate(&large)?.pem();
    let mut trailing_der = valid.der().to_vec();
    trailing_der.push(0);
    let mut forged_signature = valid.der().to_vec();
    *forged_signature
        .last_mut()
        .expect("a certificate has signature bytes") ^= 1;
    let encode = |der: &[u8]| {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(der)
        )
    };
    let invalid = "effective project signing certificate is invalid";
    let validity = "effective project signing certificate is outside its validity period";
    for (case, bad_pem, message) in [
        ("malformed", "not PEM".into(), invalid),
        ("preamble", format!("preamble\n{pem}"), invalid),
        ("trailer", format!("{pem}trailer"), invalid),
        ("multiple blocks", format!("{pem}{pem}"), invalid),
        (
            "wrong label",
            pem.replace("CERTIFICATE", "PRIVATE KEY"),
            invalid,
        ),
        ("oversize", large, invalid),
        ("trailing DER", encode(&trailing_der), invalid),
        ("forged signature", encode(&forged_signature), invalid),
        ("CA", ca, invalid),
        ("missing digitalSignature", no_sign, invalid),
        ("expired certificate", expired, validity),
        ("not yet valid", future, validity),
        (
            "key mismatch",
            mismatched,
            "effective project signing certificate does not match the signing key",
        ),
    ] {
        pgp.install(&fixture, Some(target), Some(&bad_pem), None)
            .await?;
        let status = certificate(&replica, &job)
            .await
            .expect_err("a valid global certificate must not mask invalid effective material");
        assert_eq!(status.code(), Code::Internal, "{case}");
        assert_eq!(status.message(), message, "{case}");
    }

    drop((worker, replica));
    fixture.close().await;
    Ok(())
}
