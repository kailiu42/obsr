use std::fs;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::Duration as StdDuration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::SignerConfig, load};
use obsr_db::{
    build::jobs::{
        BuildJobRepository, BuildJobSelector, CommitStatus, JobLease, PgBuildJobQueue, PgBuildJobs,
        ResultFile,
    },
    config::{ConfigurationRepository, PgConfiguration},
    dispatch::DispatchQueue,
    lease::Claim,
    pool::Db,
    sign::{
        FollowupFile, FollowupManifest, NewSigningKey, PESIGN_REPACKAGE_RECIPE, PesignBinding,
        PesignSignClaim, PgPesignBindings, PgSignTaskQueue, PgSigningKeys, PublicSigningKey,
        SignTask, SigningKeyRepository, WrappedSecret,
    },
    source::projects::{PgProjects, ProjectRepository},
    storage::{NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository},
    testing::{TestDb, expire_sign_task_lease},
};
use obsr_model::types::{Arch, BuildOutcome};
use obsr_signer::{GlobalKeyMode, Signer, SignerAuthLayer, SignerSetupError};
use obsr_storage_client::sign::SignPesignDigestsRequest;
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::openpgp::user_certification;
use obsr_storage_client::sign::proto::{
    ApkV2Purpose, CreateKeyRequest, CreateKeyResponse, DeleteKeyRequest, DeleteKeyResponse,
    ExtendKeyRequest, HashAlgorithm, PrepareSignatureRequest, PrepareSignatureResponse,
    SignApkV2DigestRequest, SignDigestRequest, SignatureType,
    sign_service_client::SignServiceClient, sign_service_server::SignService,
};
use pgp::{
    composed::{Deserializable, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey},
    crypto::hash::HashAlgorithm as OpenPgpHash,
    packet::{Signature, Subpacket, SubpacketData},
    types::{
        ExpirationDuration, KeyDetails as _, KeyVersion, Mpi, Password, PublicParams,
        SignatureBytes, Tag, Timestamp, VerifyingKey as _,
    },
};
use rand::{SeedableRng as _, rngs::StdRng};
use rsa::pkcs1::DecodeRsaPublicKey as _;
use sqlx::PgTransaction;
use time::{Duration, OffsetDateTime};
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::timeout};
use tonic::transport::Endpoint;
use tonic::{Code, Request, Status};
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};
use zeroize::Zeroizing;

const PROJECT: &str = "Signing";
const CHILD: &str = "Signing:Child";
const UNKEYED: &str = "Unkeyed";
const PESIGN_LEASE: StdDuration = StdDuration::from_secs(120);
const PESIGN_POLICY: &str = "    pesign_service_account: system:serviceaccount:obsr:pesign
  pesign:
    allowed_packages:
      - {project: Signing, package: 'driver:efi'}
      - {project: 'Signing:Child', package: 'driver:efi'}
";
const PESIGN_MD5: &str = "0123456789abcdef0123456789abcdef";
const PESIGN_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn pesign_only_signs_the_bound_key_for_a_live_allowlisted_first_round() {
    let test = TestDb::start().await;
    let db = test.db();
    let dir = tempfile::tempdir().expect("temporary signer config");
    let settings = |name, kek: &[u8]| settings_with_extra(dir.path(), name, kek, PESIGN_POLICY);
    let signer = Signer::from_settings(db.clone(), &settings("pesign", &[1; 32]).signer)
        .expect("load allowlisted signer");
    let wrong_kek = Signer::from_settings(db.clone(), &settings("wrong", &[2; 32]).signer)
        .expect("load signer with a different KEK");
    let disabled = load_signer(db, dir.path(), "disabled", &[1; 32]);
    seed_projects(db).await;
    let created = create(&signer, PROJECT, None).await;
    let key = stored_key(db, created.key_id).await;
    let (_, pem) = parse_x509_pem(
        key.ssl_certificate
            .as_deref()
            .expect("project X.509")
            .as_bytes(),
    )
    .expect("parse project X.509 PEM");
    let binding = PesignBinding {
        key_id: key.id,
        fingerprint: key.fingerprint,
        cert_der_sha256: aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &pem.contents)
            .as_ref()
            .try_into()
            .expect("SHA-256 certificate digest"),
    };
    let shard = schedule_pesign_build(db).await;
    let builds = PgBuildJobQueue::new(db).with_pesign_followups();
    let lease = claim_pesign_build(&builds).await;
    PgPesignBindings::new(db)
        .bind(lease, &binding)
        .await
        .expect("bind the project key to the first build");
    let originals = pesign_originals();
    commit_pesign_build(db, lease, &originals).await;
    let tasks = PgSignTaskQueue::new(db);
    let claim = claim_pesign_task(&tasks, shard).await;
    let request = pesign_request(&claim, &binding);

    for (changed, code) in [
        (
            SignPesignDigestsRequest {
                project: CHILD.into(),
                ..request.clone()
            },
            Code::PermissionDenied,
        ),
        (
            SignPesignDigestsRequest {
                job_attempt: request.job_attempt + 1,
                ..request.clone()
            },
            Code::PermissionDenied,
        ),
        (
            SignPesignDigestsRequest {
                task_id: request.task_id + 1,
                ..request.clone()
            },
            Code::PermissionDenied,
        ),
        (
            SignPesignDigestsRequest {
                claim_attempt: request.claim_attempt + 1,
                ..request.clone()
            },
            Code::PermissionDenied,
        ),
        (
            SignPesignDigestsRequest {
                key_id: request.key_id + 1,
                ..request.clone()
            },
            Code::FailedPrecondition,
        ),
        (
            SignPesignDigestsRequest {
                fingerprint: "0".repeat(40),
                ..request.clone()
            },
            Code::FailedPrecondition,
        ),
        (
            SignPesignDigestsRequest {
                cert_der_sha256: vec![0; 32],
                ..request.clone()
            },
            Code::FailedPrecondition,
        ),
    ] {
        assert_eq!(
            sign_pesign(&signer, changed)
                .await
                .expect_err("refuse a mismatched claim or binding")
                .code(),
            code
        );
    }
    for sha256 in [
        vec![],
        vec![vec![0; 32]; 65],
        vec![vec![0; 31]],
        vec![vec![0; 33]],
    ] {
        let malformed = SignPesignDigestsRequest {
            sha256,
            ..request.clone()
        };
        assert_eq!(
            sign_pesign(&signer, malformed)
                .await
                .expect_err("refuse a malformed digest batch")
                .code(),
            Code::InvalidArgument
        );
    }
    for (server, code) in [
        (&disabled, Code::PermissionDenied),
        (&wrong_kek, Code::Internal),
    ] {
        assert_eq!(
            sign_pesign(server, request.clone())
                .await
                .expect_err("require both opt-in and the real KEK")
                .code(),
            code
        );
    }

    let signatures = sign_pesign(&signer, request.clone())
        .await
        .expect("sign both prehashes");
    let public =
        ApkPublicKey::from_armored(&key.public_key, &binding.fingerprint).expect("read RSA key");
    let [first, second]: [_; 2] = signatures.try_into().expect("two signatures");
    public
        .verify(&[3; 32], &first)
        .expect("first modulus-width prehash signature");
    public
        .verify(&[4; 32], &second)
        .expect("second modulus-width prehash signature");

    assert!(
        expire_sign_task_lease(db.pool(), claim.id)
            .await
            .expect("expire signing lease")
    );
    assert_eq!(
        sign_pesign(&signer, request)
            .await
            .expect_err("expired claim cannot sign")
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        tasks
            .requeue_expired(&(), 1)
            .await
            .expect("requeue expired signer"),
        1
    );
    sqlx::query("UPDATE sign_tasks SET run_at = now() WHERE id = $1")
        .bind(claim.id)
        .execute(db.pool())
        .await
        .expect("skip the retry delay");
    let claim = claim_pesign_task(&tasks, shard).await;
    let manifest = FollowupManifest {
        version: 1,
        originals: originals
            .into_iter()
            .map(|file| FollowupFile {
                volume_ref: format!("original/{}", file.name),
                name: file.name,
                size: file.size,
                sha256: file.sha256,
            })
            .collect(),
        signatures: vec![FollowupFile {
            name: "driver.cpio.rsasign.sig".into(),
            volume_ref: "sign/test/driver.cpio.rsasign.sig".into(),
            size: 7,
            sha256: PESIGN_SHA256.parse().expect("signature SHA-256"),
        }],
    };
    tasks
        .complete_for_followup(&claim, &binding, &manifest)
        .await
        .expect("handoff to repackage");
    let repackage = claim_pesign_build(&builds).await;
    commit_pesign_build(db, repackage, &[pesign_file("driver-1-1.x86_64.rpm")]).await;
    let claim = claim_pesign_task(&tasks, shard).await;
    let request = pesign_request(&claim, &binding);
    PgPesignBindings::new(db)
        .load_for_signing(
            PesignSignClaim::from(&claim),
            &PROJECT.parse().expect("valid project"),
            &"driver:efi".parse().expect("valid package"),
            &binding,
        )
        .await
        .expect("this repackage claim is otherwise live and bound");
    assert_eq!(
        sign_pesign(&signer, request)
            .await
            .expect_err("repackage cannot sign raw digests")
            .code(),
        Code::PermissionDenied
    );
    test.close().await;
}

#[tokio::test]
async fn pesign_refuses_an_expired_certificate_on_a_live_bound_key() {
    let test = TestDb::start().await;
    let db = test.db();
    let dir = tempfile::tempdir().expect("temporary signer config");
    let settings = |name, kek: &[u8]| settings_with_extra(dir.path(), name, kek, PESIGN_POLICY);
    let signer = Signer::from_settings(db.clone(), &settings("pesign", &[1; 32]).signer)
        .expect("load allowlisted signer");
    let wrong_kek = Signer::from_settings(db.clone(), &settings("wrong", &[2; 32]).signer)
        .expect("load signer with a different KEK");
    seed_projects(db).await;
    let created = create(&signer, PROJECT, Some(30)).await;
    let key = stored_key(db, created.key_id).await;

    // Use a fixed past interval rather than waiting for the certificate or claim to expire.
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("certificate parameters");
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let issuer = rcgen::KeyPair::generate().expect("generate certificate key");
    let expired = params
        .self_signed(&issuer)
        .expect("issue expired certificate");
    sqlx::query("UPDATE signing_keys SET ssl_certificate = $2 WHERE id = $1")
        .bind(key.id)
        .bind(expired.pem())
        .execute(db.pool())
        .await
        .expect("store expired certificate without expiring the key");
    let binding = PesignBinding {
        key_id: key.id,
        fingerprint: key.fingerprint,
        cert_der_sha256: aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, expired.der())
            .as_ref()
            .try_into()
            .expect("SHA-256 certificate digest"),
    };
    let shard = schedule_pesign_build(db).await;
    let builds = PgBuildJobQueue::new(db).with_pesign_followups();
    let lease = claim_pesign_build(&builds).await;
    let bindings = PgPesignBindings::new(db);
    bindings
        .bind(lease, &binding)
        .await
        .expect("bind the expired certificate's exact DER digest");
    commit_pesign_build(db, lease, &pesign_originals()).await;
    let claim = claim_pesign_task(&PgSignTaskQueue::new(db), shard).await;
    let (live, _) = bindings
        .load_for_signing(
            PesignSignClaim::from(&claim),
            &PROJECT.parse().expect("valid project"),
            &"driver:efi".parse().expect("valid package"),
            &binding,
        )
        .await
        .expect("the claim and key remain live and the stored DER digest matches");
    assert!(live.expires_at.expect("expiring key") > OffsetDateTime::now_utc());

    // The wrong KEK would fail with Internal if the signer tried private-key operations first.
    for server in [&signer, &wrong_kek] {
        let error = sign_pesign(server, pesign_request(&claim, &binding))
            .await
            .expect_err("refuse to sign after the bound certificate expires");
        assert_eq!(error.code(), Code::FailedPrecondition);
        assert_eq!(error.message(), "the bound pesign certificate has expired");
    }
    test.close().await;
}

async fn schedule_pesign_build(db: &Db) -> i64 {
    sqlx::query_scalar(
        "WITH repo AS (
             INSERT INTO repositories (project_id, name)
             SELECT id, 'standard' FROM projects WHERE name = $1 RETURNING id, project_id
         )
         INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
                                 srcmd5, versrel, bcnt, buildinfo, sign, epoch, max_attempts)
         SELECT repo.id, 'x86_64', 'driver:efi', p.repo_shard_id, 'pesign-test',
                $2, '1-1', 1, '<buildinfo/>', true, 1, 2
         FROM repo JOIN projects p ON p.id = repo.project_id RETURNING repo_shard_id",
    )
    .bind(PROJECT)
    .bind(PESIGN_MD5)
    .fetch_one(db.pool())
    .await
    .expect("schedule a pesign build")
}

fn pesign_file(name: &str) -> ResultFile {
    ResultFile {
        name: name.into(),
        size: 7,
        md5: PESIGN_MD5.parse().expect("file MD5"),
        sha256: PESIGN_SHA256.parse().expect("file SHA-256"),
    }
}

fn pesign_originals() -> [ResultFile; 3] {
    [
        "driver-unsigned.rpm",
        "driver.cpio.rsasign",
        PESIGN_REPACKAGE_RECIPE,
    ]
    .map(pesign_file)
}

async fn claim_pesign_build(queue: &PgBuildJobQueue) -> JobLease {
    let arch: Arch = "x86_64".parse().expect("valid build architecture");
    let [claim]: [_; 1] = queue
        .claim(
            &BuildJobSelector {
                worker_incarnation: None,
                host_arch: arch.clone(),
                arch,
                session_id: "pesign-test-session".into(),
            },
            1,
            PESIGN_LEASE,
            "pesign-worker",
        )
        .await
        .expect("claim build job")
        .try_into()
        .expect("one build assignment");
    claim.item.lease
}

async fn commit_pesign_build(db: &Db, lease: JobLease, files: &[ResultFile]) {
    let mut tx = db.pool().begin().await.expect("begin worker result");
    assert_eq!(
        PgBuildJobs
            .commit_result(&mut tx, lease, &BuildOutcome::Succeeded, files)
            .await
            .expect("accept worker result"),
        CommitStatus::Accepted
    );
    tx.commit().await.expect("commit worker result");
}

async fn claim_pesign_task(tasks: &PgSignTaskQueue, shard: i64) -> Claim<SignTask> {
    let [claim]: [_; 1] = tasks
        .claim(&shard, 1, PESIGN_LEASE, "pesign-test-signer")
        .await
        .expect("claim signing task")
        .try_into()
        .expect("one signing claim");
    claim
}

fn pesign_request(claim: &Claim<SignTask>, binding: &PesignBinding) -> SignPesignDigestsRequest {
    SignPesignDigestsRequest {
        project: PROJECT.into(),
        job_id: claim.item.job_id.get(),
        job_attempt: claim.item.job_attempt.get(),
        task_id: claim.id,
        claim_attempt: claim.attempt.number(),
        key_id: binding.key_id,
        fingerprint: binding.fingerprint.clone(),
        cert_der_sha256: binding.cert_der_sha256.to_vec(),
        sha256: vec![vec![3; 32], vec![4; 32]],
    }
}

async fn sign_pesign(
    signer: &Signer,
    request: SignPesignDigestsRequest,
) -> Result<Vec<Vec<u8>>, Status> {
    signer
        .sign_pesign_digests(Request::new(request))
        .await
        .map(|response| response.into_inner().signatures)
}

#[tokio::test]
async fn project_signatures_inherit_extend_and_fail_closed_after_rotation() {
    let test = TestDb::start().await;
    let db = test.db();
    let dir = tempfile::tempdir().expect("temporary signer config");
    let signer = load_signer(db, dir.path(), "good", &[1; 32]);
    let wrong_kek = load_signer(db, dir.path(), "wrong", &[2; 32]);
    let malformed = settings(dir.path(), "short", &[1; 31]);
    assert!(matches!(
        Signer::from_settings(db.clone(), &malformed.signer),
        Err(SignerSetupError::InvalidKek)
    ));
    seed_projects(db).await;

    assert!(signer.is_ready().await);
    assert!(
        wrong_kek.is_ready().await,
        "no global key requires a KEK yet"
    );
    assert_eq!(
        prepare(&signer, CHILD, None)
            .await
            .expect_err("no key exists")
            .code(),
        Code::NotFound
    );

    let created = create(&signer, PROJECT, Some(1)).await;
    let original = stored_key(db, created.key_id).await;
    assert_project_certificate(&original, Duration::days(1));
    let auto_renewed_since = OffsetDateTime::now_utc();
    let inherited = prepare(&signer, CHILD, Some(0))
        .await
        .expect("prepare with parent key and auto-extend");
    assert_eq!(inherited.fingerprint, created.fingerprint);
    assert_eq!(inherited.key_id, created.key_id);
    assert_ne!(
        inherited.public_key, created.public_key,
        "auto-extension re-signs the user ID"
    );

    let key = stored_key(db, inherited.key_id).await;
    assert_eq!(key.user_id, "Signing OBS Project <Signing@signer.test>");
    assert_eq!(key.public_key, inherited.public_key);
    assert_renewed_certificate(&key, auto_renewed_since, Duration::days(800));
    assert!(
        inherited.created > 0,
        "cannot set signature time before key creation"
    );
    let now = u32::try_from(OffsetDateTime::now_utc().unix_timestamp()).expect("v4 time");
    let capped = prepare(&signer, CHILD, Some(now + 240))
        .await
        .expect("small clock skew is allowed");
    let after = u32::try_from(OffsetDateTime::now_utc().unix_timestamp()).expect("v4 time");
    assert!((now..=after).contains(&capped.created));
    assert_eq!(
        prepare(&signer, CHILD, Some(u32::MAX))
            .await
            .expect_err("far future signature")
            .code(),
        Code::InvalidArgument
    );

    let sign = SignDigestRequest {
        key_id: inherited.key_id,
        fingerprint: inherited.fingerprint,
        hash: HashAlgorithm::Sha256.into(),
        digest: vec![3; 32],
    };
    assert_eq!(
        signer
            .sign_digest(Request::new(sign.clone()))
            .await
            .expect("sign with original key")
            .into_inner()
            .signature
            .len(),
        4096 / 8
    );
    let apk = apk_request(CHILD, sign.key_id, &sign.fingerprint);
    let public = ApkPublicKey::from_armored(&inherited.public_key, &sign.fingerprint)
        .expect("inherited certificate can sign APK v2");
    for purpose in [ApkV2Purpose::Package, ApkV2Purpose::Index] {
        let signature = sign_apk(
            &signer,
            SignApkV2DigestRequest {
                purpose: purpose.into(),
                ..apk.clone()
            },
        )
        .await
        .expect("inherited APK v2 signature");
        public
            .verify(&[3; 32], &signature)
            .expect("verify the fixed-width signature against the original digest");
    }
    assert_eq!(
        sign_apk(&wrong_kek, apk.clone())
            .await
            .expect_err("APK signing must unwrap keys with the configured KEK")
            .code(),
        Code::Internal
    );
    for (project, code) in [
        ("", Code::InvalidArgument),
        ("Signing:Missing", Code::NotFound),
        (UNKEYED, Code::FailedPrecondition),
    ] {
        assert_eq!(
            sign_apk(
                &signer,
                SignApkV2DigestRequest {
                    project: project.into(),
                    ..apk.clone()
                },
            )
            .await
            .expect_err("a request must name an existing project covered by the key")
            .code(),
            code,
            "project {project:?}"
        );
    }
    assert_eq!(
        sign_apk(
            &signer,
            SignApkV2DigestRequest {
                fingerprint: "0".repeat(40),
                ..apk.clone()
            },
        )
        .await
        .expect_err("a matching key ID does not authorize a different fingerprint")
        .code(),
        Code::FailedPrecondition
    );
    for purpose in [ApkV2Purpose::Unspecified.into(), i32::MAX] {
        assert_eq!(
            sign_apk(
                &signer,
                SignApkV2DigestRequest {
                    purpose,
                    ..apk.clone()
                },
            )
            .await
            .expect_err("unsupported APK purpose")
            .code(),
            Code::InvalidArgument
        );
    }
    assert_eq!(
        sign_apk(
            &signer,
            SignApkV2DigestRequest {
                sha256: vec![3; 31],
                ..apk.clone()
            },
        )
        .await
        .expect_err("APK digests must be 32 bytes")
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        wrong_kek
            .sign_digest(Request::new(sign.clone()))
            .await
            .expect_err("wrong KEK cannot unwrap the signing key")
            .code(),
        Code::Internal
    );
    assert_eq!(
        signer
            .sign_digest(Request::new(SignDigestRequest {
                fingerprint: "0000000000000000000000000000000000000000".into(),
                ..sign.clone()
            }))
            .await
            .expect_err("fingerprint does not match")
            .code(),
        Code::FailedPrecondition
    );

    assert_eq!(
        signer
            .extend_key(Request::new(ExtendKeyRequest {
                project: CHILD.into(),
                days: None,
            }))
            .await
            .expect_err("explicit extension cannot extend an inherited key")
            .code(),
        Code::NotFound
    );
    let explicitly_renewed_since = OffsetDateTime::now_utc();
    let extended = signer
        .extend_key(Request::new(ExtendKeyRequest {
            project: PROJECT.into(),
            days: Some(45),
        }))
        .await
        .expect("extend the project's own key")
        .into_inner();
    assert_eq!(extended.key_id, key.id);
    assert_eq!(extended.fingerprint, sign.fingerprint);
    assert_ne!(extended.public_key, inherited.public_key);
    let renewed = stored_key(db, extended.key_id).await;
    assert_eq!(renewed.public_key, extended.public_key);
    assert_renewed_certificate(&renewed, explicitly_renewed_since, Duration::days(45));

    let replacement = create(&signer, PROJECT, None).await;
    assert_ne!(replacement.fingerprint, sign.fingerprint);
    assert_eq!(
        sign_apk(&signer, apk)
            .await
            .expect_err("rotation invalidates previously prepared APK requests")
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        signer
            .sign_digest(Request::new(sign))
            .await
            .expect_err("retired key cannot sign, even with a warm cache")
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        prepare(&signer, CHILD, None)
            .await
            .expect("replacement resolves")
            .fingerprint,
        replacement.fingerprint
    );

    let global = signer
        .generate_global(
            "Global OBS Test <signer@signer.test>",
            GlobalKeyMode::IfMissing,
        )
        .await
        .expect("install global key");
    assert_project_certificate(&global, Duration::days(800));
    let existing = signer
        .generate_global("Different user ID", GlobalKeyMode::IfMissing)
        .await
        .expect("leaving existing global key is a successful no-op");
    assert_eq!(existing, global);
    assert_eq!(
        prepare(&signer, UNKEYED, None)
            .await
            .expect("global fallback")
            .key_id,
        global.id
    );
    assert!(signer.is_ready().await);
    assert!(
        !wrong_kek.is_ready().await,
        "global key requires the other KEK"
    );
    let global_apk = apk_request(UNKEYED, global.id, &global.fingerprint);
    let signature = sign_apk(&signer, global_apk.clone())
        .await
        .expect("sign using the global fallback and warm the cache");
    ApkPublicKey::from_armored(&global.public_key, &global.fingerprint)
        .expect("global APK key")
        .verify(&[3; 32], &signature)
        .expect("verify the signature under the global key");
    assert_eq!(
        sign_apk(
            &signer,
            SignApkV2DigestRequest {
                project: CHILD.into(),
                ..global_apk.clone()
            },
        )
        .await
        .expect_err("global key cannot override a more specific active key")
        .code(),
        Code::FailedPrecondition
    );

    let mut tx = db.pool().begin().await.expect("expire global key");
    PgSigningKeys
        .extend(
            &mut tx,
            global.id,
            &global.public_key,
            Some(OffsetDateTime::now_utc() - Duration::days(1)),
        )
        .await
        .expect("set a past expiry");
    tx.commit().await.expect("commit expiration");
    assert_eq!(
        sign_apk(&signer, global_apk)
            .await
            .expect_err("an expired APK key cannot sign even with a warm cache")
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        prepare(&signer, UNKEYED, None)
            .await
            .expect_err("expired key")
            .code(),
        Code::NotFound
    );
    assert!(
        signer.is_ready().await,
        "readiness checks the KEK even for an expired key"
    );
    assert!(!wrong_kek.is_ready().await);
    db.pool().close().await;
    assert!(
        !signer.is_ready().await,
        "unavailable PostgreSQL makes the signer unready"
    );
}

#[tokio::test]
async fn deleting_a_project_key_falls_back_on_every_replica_and_is_idempotent() {
    let test = TestDb::start().await;
    let db = test.db();
    seed_projects(db).await;
    let dir = tempfile::tempdir().expect("temporary signer configs");
    let a = load_signer(db, dir.path(), "a", &[1; 32]);
    let b = load_signer(db, dir.path(), "b", &[1; 32]);
    let replicas = [("a", &a), ("b", &b)];
    let global = a
        .generate_global(
            "Global OBS Test <signer@signer.test>",
            GlobalKeyMode::IfMissing,
        )
        .await
        .expect("install global key");
    let parent = create(&a, PROJECT, None).await;
    let inherited_apk = apk_request(CHILD, parent.key_id, &parent.fingerprint);
    sign_apk(&b, inherited_apk.clone())
        .await
        .expect("replica signs for the child with the parent key");
    let child = create(&a, CHILD, None).await;
    assert_eq!(
        sign_apk(&b, inherited_apk)
            .await
            .expect_err("a child key supersedes the still-active parent key")
            .code(),
        Code::FailedPrecondition
    );
    let old_request = SignDigestRequest {
        key_id: child.key_id,
        fingerprint: child.fingerprint,
        hash: HashAlgorithm::Sha256.into(),
        digest: vec![7; 32],
    };
    let old_apk = apk_request(CHILD, old_request.key_id, &old_request.fingerprint);
    for (name, signer) in replicas {
        let signature = signer
            .sign_digest(Request::new(old_request.clone()))
            .await
            .expect("sign with the child key to warm the replica cache")
            .into_inner()
            .signature;
        assert_eq!(signature.len(), 4096 / 8, "replica {name}: child signature");
    }

    let retired = delete(&a, CHILD)
        .await
        .expect("delete the child's own key")
        .retired
        .expect("delete reports the retired key");
    assert_eq!(retired.key_id, old_request.key_id);
    assert_eq!(retired.fingerprint, old_request.fingerprint);
    {
        let mut conn = db.pool().acquire().await.expect("inspect retired key");
        let public = PgSigningKeys
            .public_key(&mut conn, retired.key_id)
            .await
            .expect("look up retired key")
            .expect("retirement preserves the public key");
        assert!(public.retired_at.is_some(), "public key is marked retired");
        assert!(
            PgSigningKeys
                .load_secret(&mut conn, retired.key_id)
                .await
                .expect("look up retired key envelope")
                .is_none(),
            "retirement deletes the private key envelope"
        );
    }
    for (name, signer) in replicas {
        assert_eq!(
            sign_apk(signer, old_apk.clone())
                .await
                .expect_err("retired APK key cannot sign even with a warm cache")
                .code(),
            Code::FailedPrecondition,
            "replica {name}: old APK request"
        );
        assert_eq!(
            signer
                .sign_digest(Request::new(old_request.clone()))
                .await
                .expect_err("retired key cannot sign even with a warm cache")
                .code(),
            Code::FailedPrecondition,
            "replica {name}: reject old request"
        );
        let inherited = prepare(signer, CHILD, None)
            .await
            .expect("resolve parent key after deleting child key");
        assert_eq!(
            inherited.key_id, parent.key_id,
            "replica {name}: parent key"
        );
        assert_eq!(inherited.fingerprint, parent.fingerprint, "replica {name}");
        let inherited_apk = apk_request(CHILD, inherited.key_id, &inherited.fingerprint);
        let signature = sign_apk(signer, inherited_apk)
            .await
            .expect("APK signing falls back to the newly effective key");
        ApkPublicKey::from_armored(&inherited.public_key, &inherited.fingerprint)
            .expect("parent APK key")
            .verify(&[3; 32], &signature)
            .expect("verify the signature with the new effective key");
        let signature = signer
            .sign_digest(Request::new(SignDigestRequest {
                key_id: inherited.key_id,
                fingerprint: inherited.fingerprint,
                hash: inherited.hash,
                digest: vec![7; 32],
            }))
            .await
            .expect("sign with the inherited parent key")
            .into_inner()
            .signature;
        assert_eq!(
            signature.len(),
            4096 / 8,
            "replica {name}: parent signature"
        );
    }

    assert!(
        delete(&b, CHILD)
            .await
            .expect("repeat deletion on the other replica")
            .retired
            .is_none(),
        "repeated deletion does not retire the inherited parent key"
    );
    let retired_parent = delete(&a, PROJECT)
        .await
        .expect("delete parent key")
        .retired
        .expect("delete reports the retired parent key");
    assert_eq!(retired_parent.key_id, parent.key_id);
    for (name, signer) in replicas {
        assert_eq!(
            sign_apk(
                signer,
                apk_request(CHILD, parent.key_id, &parent.fingerprint)
            )
            .await
            .expect_err("APK signing rejects the cached, retired parent key")
            .code(),
            Code::FailedPrecondition,
            "replica {name}: retired parent APK key"
        );
        let inherited = prepare(signer, CHILD, None)
            .await
            .expect("resolve global key after deleting parent key");
        assert_eq!(inherited.key_id, global.id, "replica {name}: global key");
        assert_eq!(inherited.fingerprint, global.fingerprint, "replica {name}");
    }

    assert!(
        delete(&a, UNKEYED)
            .await
            .expect("delete project key for a project with no key of its own")
            .retired
            .is_none(),
        "deleting a project's own key must not delete the global fallback"
    );
    for (project, code) in [("Missing", Code::NotFound), ("", Code::InvalidArgument)] {
        assert_eq!(
            delete(&a, project)
                .await
                .expect_err("delete must reject an unknown or invalid project")
                .code(),
            code,
            "project {project:?}"
        );
    }
    let mut conn = db.pool().acquire().await.expect("inspect global key");
    let active = PgSigningKeys
        .active_global_key(&mut conn)
        .await
        .expect("look up active global key")
        .expect("global key remains active");
    assert_eq!(
        active.id, global.id,
        "deletion leaves the global key intact"
    );
}

#[tokio::test]
async fn imports_plain_and_passphrase_protected_global_keys_from_files() {
    const CREATED: u32 = 1_700_000_000;
    const USER_ID: &str = "Imported key without an email address";
    const PASSPHRASE: &str = "fixture passphrase ";
    let mut rng = StdRng::seed_from_u64(1_600_000_000);
    let mut fixture = import_fixture(USER_ID, CREATED, &mut rng);
    let fingerprint = hex::encode_upper(fixture.fingerprint().as_bytes());

    let test = TestDb::start().await;
    seed_projects(test.db()).await;
    let dir = tempfile::tempdir().expect("temporary signer config");
    let signer = load_signer(test.db(), dir.path(), "import", &[3; 32]);
    let plain_path = dir.path().join("plain.asc");
    write_fixture_armor(&plain_path, &fixture);

    fixture
        .primary_key
        .set_password(&mut rng, &Password::from(PASSPHRASE))
        .expect("encrypt fixture secret");
    let encrypted_path = dir.path().join("encrypted.asc");
    write_fixture_armor(&encrypted_path, &fixture);
    let password_path = dir.path().join("passphrase");
    write_private(&password_path, format!("{PASSPHRASE}\r\n").as_bytes());
    let bad_password_path = dir.path().join("wrong-passphrase");
    write_private(&bad_password_path, b"wrong passphrase\n");

    let plain = signer
        .import_global(&plain_path, None)
        .await
        .expect("wrap and install unencrypted key");
    assert_eq!(plain.fingerprint, fingerprint);
    assert_eq!(plain.key_size, 2048);
    assert_eq!(plain.user_id, USER_ID);
    assert_eq!(plain.expires_at, None);
    assert_project_certificate(&plain, Duration::days(800));
    let prepared = prepare(&signer, PROJECT, Some(0))
        .await
        .expect("resolve imported key");
    assert_eq!(prepared.key_id, plain.id);
    assert_eq!(
        prepared.created, CREATED,
        "signature time uses the OpenPGP packet timestamp, not database registration"
    );
    for invalid in [None, Some(bad_password_path.as_path())] {
        assert_eq!(
            signer
                .import_global(&encrypted_path, invalid)
                .await
                .expect_err("a valid passphrase is required")
                .code(),
            Code::InvalidArgument
        );
    }
    assert_eq!(
        prepare(&signer, PROJECT, None)
            .await
            .expect("failed import preserves key")
            .key_id,
        plain.id
    );

    let encrypted = signer
        .import_global(&encrypted_path, Some(&password_path))
        .await
        .expect("decrypt and install passphrase-protected key");
    assert_ne!(encrypted.id, plain.id);
    assert_eq!(encrypted.fingerprint, fingerprint);
    assert_project_certificate(&encrypted, Duration::days(800));
    assert_eq!(
        sign_apk(&signer, apk_request(PROJECT, plain.id, &fingerprint))
            .await
            .expect_err("matching fingerprint cannot authorize a retired record ID")
            .code(),
        Code::FailedPrecondition
    );
    let digest = [7; 32];
    let signature = signer
        .sign_digest(Request::new(SignDigestRequest {
            key_id: encrypted.id,
            fingerprint: fingerprint.clone(),
            hash: HashAlgorithm::Sha256.into(),
            digest: digest.to_vec(),
        }))
        .await
        .expect("sign using wrapped imported key")
        .into_inner()
        .signature;
    fixture
        .primary_key
        .public_key()
        .verify(
            OpenPgpHash::Sha256,
            &digest,
            &SignatureBytes::Mpis(vec![Mpi::from_slice(&signature)]),
        )
        .expect("verify signature under the original OpenPGP key");
    assert_eq!(
        sign_apk(&signer, apk_request(PROJECT, encrypted.id, &fingerprint))
            .await
            .expect_err("an OpenPGP-valid UID without an email cannot name an APK signature")
            .code(),
        Code::DataLoss
    );

    // Re-certify the same primary key with an explicit, signed key expiration.
    let mut write_with_expiration = |file: &Path, expiry: i64| {
        let user = &mut fixture.details.users[0];
        let mut config = user.signatures[0]
            .config()
            .expect("self-certification")
            .clone();
        let duration = u32::try_from(expiry - i64::from(CREATED)).expect("OpenPGP lifetime");
        let duration =
            ExpirationDuration::from_secs(NonZeroU32::new(duration).expect("positive lifetime"));
        config
            .hashed_subpackets
            .retain(|packet| !matches!(packet.data, SubpacketData::KeyExpirationTime(_)));
        config.hashed_subpackets.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(duration))
                .expect("key expiration subpacket"),
        );
        user.signatures[0] = config
            .sign_certification(
                &fixture.primary_key,
                fixture.primary_key.public_key(),
                &Password::from(PASSPHRASE),
                Tag::UserId,
                &user.id,
            )
            .expect("certify key with expiration");
        write_fixture_armor(file, &fixture);
    };
    let expired_path = dir.path().join("expired.asc");
    write_with_expiration(&expired_path, i64::from(CREATED) + 60);
    let failure = signer
        .import_global(&expired_path, Some(&password_path))
        .await
        .expect_err("expired key cannot replace the active key");
    assert_eq!(failure.code(), Code::InvalidArgument);
    assert_eq!(failure.message(), "signing key has expired");
    assert_eq!(
        prepare(&signer, PROJECT, None)
            .await
            .expect("failed issuance preserves the active key")
            .key_id,
        encrypted.id
    );

    let expiring_path = dir.path().join("expiring.asc");
    let expires_at = (OffsetDateTime::now_utc() + Duration::days(30)).unix_timestamp();
    write_with_expiration(&expiring_path, expires_at);
    let expiring = signer
        .import_global(&expiring_path, Some(&password_path))
        .await
        .expect("install key with signed expiration");
    assert_eq!(
        expiring
            .expires_at
            .expect("stored expiration")
            .unix_timestamp(),
        expires_at
    );
    assert_project_certificate(&expiring, Duration::days(30));
}

#[tokio::test]
async fn startup_backfills_legacy_keys_across_pages_and_preserves_pem_on_restart() {
    const EXPIRED_ROWS: usize = 32;
    let test = TestDb::start().await;
    let db = test.db();
    seed_projects(db).await;
    let dir = tempfile::tempdir().expect("temporary signer config");
    let mut config = settings(dir.path(), "legacy", &[5; 32]);
    let importer = Signer::from_settings(db.clone(), &config.signer).expect("load importer");
    let path = dir.path().join("legacy.asc");
    write_fixture_armor(
        &path,
        &import_fixture(
            "Legacy OBS Test <legacy@signer.test>",
            1_700_000_000,
            &mut StdRng::seed_from_u64(1_600_000_000),
        ),
    );
    let imported = importer
        .import_global(&path, None)
        .await
        .expect("obtain one real envelope for all legacy fixtures");
    fs::remove_file(path).expect("remove unwrapped import fixture");

    // No TokenReview calls are needed: the loopback probe omits its bearer token.
    let review = &mut config.signer.service_auth.token_review;
    review.ca_file = dir.path().join("review-trust.pem");
    write_private(
        &review.ca_file,
        imported
            .ssl_certificate
            .as_deref()
            .expect("imported PEM for trust fixture")
            .as_bytes(),
    );
    review.token_file = dir.path().join("review-token");
    write_private(&review.token_file, b"test-review-token\n");
    let auth = SignerAuthLayer::from_settings(&config.signer)
        .await
        .expect("load signer auth");

    let mut tx = db.pool().begin().await.expect("begin legacy fixtures");
    let envelope = PgSigningKeys
        .load_secret(&mut tx, imported.id)
        .await
        .expect("load real wrapped key")
        .expect("imported envelope");
    let legacy = NewSigningKey {
        fingerprint: &imported.fingerprint,
        algorithm: &imported.algorithm,
        key_size: imported.key_size,
        user_id: &imported.user_id,
        public_key: &imported.public_key,
        ssl_certificate: None,
        expires_at: imported.expires_at,
    };
    let bad_id = legacy_project_id(&mut tx, "LegacyCorrupt").await;
    let bad = PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(bad_id),
            &legacy,
            &WrappedSecret::new(envelope.kek_id().to_owned(), vec![0]),
        )
        .await
        .expect("seed a row with a malformed envelope");
    let expired_at = OffsetDateTime::now_utc() - Duration::days(1);
    let expired = NewSigningKey {
        expires_at: Some(expired_at),
        ..legacy
    };
    for index in 0..EXPIRED_ROWS {
        let id = legacy_project_id(&mut tx, &format!("LegacyExpired{index}")).await;
        PgSigningKeys
            .create_or_replace(&mut tx, Some(id), &expired, &envelope)
            .await
            .expect("seed an expired legacy row");
    }
    let parent_id = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse().expect("valid project name"))
        .await
        .expect("look up parent project")
        .expect("seeded parent project")
        .id;
    let parent = PgSigningKeys
        .create_or_replace(&mut tx, Some(parent_id), &legacy, &envelope)
        .await
        .expect("seed ancestor key after the first page");
    let global = PgSigningKeys
        .create_or_replace(&mut tx, None, &legacy, &envelope)
        .await
        .expect("seed global fallback after the first page");
    tx.commit().await.expect("commit legacy fixtures");

    let a = Signer::from_settings(db.clone(), &config.signer).expect("load replica a");
    let b = Signer::from_settings(db.clone(), &config.signer).expect("load replica b");
    let replicas = RunningReplicas::start(&[&a, &b], &auth).await;
    // No successful RPC precedes this checkpoint: service startup must do the work.
    wait_for_certificate(db, global.id).await;
    replicas.stop().await;
    let parent = backfilled_key(db, parent).await;
    let global = backfilled_key(db, global).await;
    {
        let mut conn = db.pool().acquire().await.expect("inspect skipped keys");
        let missing = PgSigningKeys
            .list_missing_certificates(&mut conn, None, u8::MAX)
            .await
            .expect("list skipped legacy rows");
        assert_eq!(missing.len(), EXPIRED_ROWS + 1);
        assert_eq!(missing[0], bad, "the malformed row is left untouched");
        assert!(
            missing[1..].iter().all(|row| row
                .expires_at
                .is_some_and(|expiry| expiry.unix_timestamp() == expired_at.unix_timestamp())),
            "only the expired fixtures and the malformed row are skipped"
        );
    }

    // This higher-ID row proves the restarted process has scanned past both
    // existing PEMs before we check that neither of them was reissued.
    let mut tx = db.pool().begin().await.expect("begin restart fixture");
    let marker_id = legacy_project_id(&mut tx, "LegacyRestart").await;
    let marker = PgSigningKeys
        .create_or_replace(&mut tx, Some(marker_id), &legacy, &envelope)
        .await
        .expect("seed a legacy key after both PEMs were backfilled");
    tx.commit().await.expect("commit restart fixture");

    let restarted = Signer::from_settings(db.clone(), &config.signer).expect("reload signer");
    let replicas = RunningReplicas::start(&[&restarted], &auth).await;
    wait_for_certificate(db, marker.id).await;
    for (project, key) in [(CHILD, parent), (UNKEYED, global)] {
        assert_eq!(
            stored_key(db, key.id).await,
            key,
            "restart must preserve the original PEM byte-for-byte for {project}"
        );
        let prepared = prepare(&restarted, project, None)
            .await
            .expect("resolve the backfilled key after restarting");
        assert_eq!(
            prepared.key_id, key.id,
            "effective signing key for {project}"
        );
        let signature = sign_apk(&restarted, apk_request(project, key.id, &key.fingerprint))
            .await
            .expect("sign using backfilled key after restart");
        ApkPublicKey::from_armored(&key.public_key, &key.fingerprint)
            .expect("backfilled key is valid for APK signing")
            .verify(&[3; 32], &signature)
            .expect("verify signature against the original public key");
    }
    replicas.stop().await;
}

struct RunningReplicas {
    shutdown: watch::Sender<()>,
    tasks: JoinSet<()>,
}

impl RunningReplicas {
    async fn start(signers: &[&Signer], auth: &SignerAuthLayer) -> Self {
        let (shutdown, receiver) = watch::channel(());
        let mut tasks = JoinSet::new();
        let mut listeners = Vec::with_capacity(signers.len());
        for _ in signers {
            listeners.push(
                TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind signer loopback listener"),
            );
        }
        let mut endpoints = Vec::with_capacity(signers.len());
        for (&signer, listener) in signers.iter().zip(listeners) {
            let addr = listener.local_addr().expect("signer loopback address");
            endpoints.push(
                Endpoint::from_shared(format!("http://{addr}"))
                    .expect("valid signer endpoint")
                    .connect_timeout(StdDuration::from_secs(5))
                    .timeout(StdDuration::from_secs(5)),
            );
            let signer = signer.clone();
            let auth = auth.clone();
            let mut receiver = receiver.clone();
            tasks.spawn(async move {
                signer
                    .serve(listener, auth, async move {
                        let _ = receiver.changed().await;
                    })
                    .await
                    .expect("serve signer replica");
            });
        }
        for endpoint in endpoints {
            let channel = endpoint.connect().await.expect("connect to running signer");
            let error = SignServiceClient::new(channel)
                .prepare_signature(PrepareSignatureRequest {
                    project: CHILD.into(),
                    r#type: SignatureType::Binary.into(),
                    created: None,
                })
                .await
                .expect_err("signer rejects a probe without a bearer token");
            assert_eq!(error.code(), Code::Unauthenticated);
        }
        Self { shutdown, tasks }
    }

    async fn stop(self) {
        let Self {
            shutdown,
            mut tasks,
        } = self;
        drop(shutdown);
        timeout(StdDuration::from_secs(10), async {
            while let Some(result) = tasks.join_next().await {
                result.expect("signer replica stopped cleanly");
            }
        })
        .await
        .expect("signer replicas shut down before deadline");
    }
}

async fn legacy_project_id(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    PgProjects
        .create(tx, &name.parse().expect("valid legacy project name"))
        .await
        .expect("create legacy project")
        .id
}

async fn stored_key(db: &Db, key_id: i64) -> PublicSigningKey {
    let mut conn = db.pool().acquire().await.expect("inspect stored key");
    PgSigningKeys
        .public_key(&mut conn, key_id)
        .await
        .expect("read stored key")
        .expect("key exists")
}

async fn wait_for_certificate(db: &Db, key_id: i64) {
    timeout(StdDuration::from_secs(10), async {
        let mut interval = tokio::time::interval(StdDuration::from_millis(25));
        loop {
            interval.tick().await;
            if stored_key(db, key_id).await.ssl_certificate.is_some() {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("startup scan did not backfill key {key_id} before deadline"));
}

async fn backfilled_key(db: &Db, before: PublicSigningKey) -> PublicSigningKey {
    let mut after = stored_key(db, before.id).await;
    assert_project_certificate(&after, Duration::days(800));
    let pem = after.ssl_certificate.take();
    assert_eq!(after, before, "backfill changes only the PEM");
    after.ssl_certificate = pem;
    after
}

#[expect(
    clippy::disallowed_types,
    reason = "constructs an OpenPGP import fixture"
)]
fn import_fixture(user_id: &str, created: u32, rng: &mut StdRng) -> SignedSecretKey {
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Rsa(2048))
        .primary_user_id(user_id.to_owned())
        .can_sign(true)
        .can_certify(true)
        .created_at(Timestamp::from_secs(created))
        .build()
        .expect("configure fixture secret")
        .generate(rng)
        .expect("generate fixture secret")
}

#[expect(
    clippy::disallowed_types,
    reason = "serializes an OpenPGP import fixture"
)]
fn write_fixture_armor(path: &Path, fixture: &SignedSecretKey) {
    let armor = Zeroizing::new(
        fixture
            .to_armored_string(Default::default())
            .expect("armor fixture secret"),
    );
    write_private(path, armor.as_bytes());
}

fn assert_renewed_certificate(key: &PublicSigningKey, since: OffsetDateTime, lifetime: Duration) {
    let now = OffsetDateTime::now_utc();
    let expected = (since + lifetime).unix_timestamp()..=(now + lifetime).unix_timestamp();
    let expiry = key.expires_at.expect("renewal stores an expiration");
    assert!(
        expected.contains(&expiry.unix_timestamp()),
        "renewal expiration {expiry} must be {lifetime} from issuance"
    );
    assert_project_certificate(key, lifetime);
}

fn assert_project_certificate(key: &PublicSigningKey, max_lifetime: Duration) {
    let text = key
        .ssl_certificate
        .as_deref()
        .expect("stored X.509 certificate");
    assert!(text.len() <= 16 * 1024);
    assert!(text.starts_with("-----BEGIN CERTIFICATE-----"));
    let (remaining, pem) = parse_x509_pem(text.as_bytes()).expect("read certificate PEM");
    assert_eq!(pem.label, "CERTIFICATE");
    assert!(
        remaining.iter().all(u8::is_ascii_whitespace),
        "one PEM block"
    );
    let (remaining, cert) = parse_x509_certificate(&pem.contents).expect("read certificate DER");
    assert!(remaining.is_empty(), "one DER certificate");
    assert_eq!(cert.issuer(), cert.subject());
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.113549.1.1.11",
        "sha256WithRSAEncryption"
    );
    cert.verify_signature(None)
        .expect("verify X.509 self-signature");
    assert!(!cert.is_ca());
    let usage = cert
        .key_usage()
        .expect("valid key usage")
        .expect("key usage");
    assert!(usage.value.digital_signature());
    assert!(!usage.value.key_cert_sign());

    let (pgp, _) = SignedPublicKey::from_armor_single(key.public_key.as_bytes())
        .expect("read stored OpenPGP certificate");
    let PublicParams::RSA(public) = pgp.public_params() else {
        panic!("expected an RSA OpenPGP primary key");
    };
    let x509_public_key =
        rsa::PublicKey::from_pkcs1_der(cert.public_key().subject_public_key.data.as_ref())
            .expect("derive RSA public key from X.509 SPKI");
    assert_eq!(x509_public_key, public.key);

    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    let pgp_created = i64::from(pgp.created_at().as_secs());
    let pgp_expiry = user_certification(&pgp.primary_key, &pgp.details.users[0])
        .and_then(Signature::key_expiration_time)
        .and_then(ExpirationDuration::as_secs)
        .map(|duration| pgp_created + i64::from(duration));
    assert!(start >= pgp_created);
    assert!(start < end);
    assert!(end - start <= max_lifetime.whole_seconds());
    assert_eq!(
        key.expires_at.map(OffsetDateTime::unix_timestamp),
        pgp_expiry
    );
    if let Some(expiry) = key.expires_at {
        assert_eq!(end, expiry.unix_timestamp());
    } else {
        assert_eq!(end - start, max_lifetime.whole_seconds());
    }
}

fn settings(dir: &Path, name: &str, kek: &[u8]) -> SignerConfig {
    settings_with_extra(dir, name, kek, "")
}

fn settings_with_extra(dir: &Path, name: &str, kek: &[u8], extra: &str) -> SignerConfig {
    let key = dir.join(format!("{name}-kek"));
    write_private(&key, format!("{}\n", STANDARD.encode(kek)).as_bytes());
    let config = dir.join(format!("{name}.yaml"));
    fs::write(
        &config,
        format!(
            "\
database: {{url: 'postgres://obsr@localhost/obsr'}}
signer:
  listen: '127.0.0.1:0'
  key_backend: {{type: envelope, kek_file: '{}'}}
  key_cache_ttl: 5m
  max_concurrency: 4
  service_auth:
    allowed_service_accounts: [system:serviceaccount:obsr:obsr-repostore]
{extra}",
            key.display(),
        ),
    )
    .expect("write signer config");
    load(&LoadOptions {
        file: FileSource::Path(config),
        env: EnvSource::Vars(Default::default()),
        ..LoadOptions::default()
    })
    .expect("valid signer config")
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
        .expect("open private fixture file")
        .write_all(bytes)
        .expect("write private fixture");
}

fn load_signer(db: &Db, dir: &Path, name: &str, kek: &[u8]) -> Signer {
    Signer::from_settings(db.clone(), &settings(dir, name, kek).signer).expect("load signer")
}

async fn seed_projects(db: &Db) {
    let mut tx = db.pool().begin().await.expect("begin signer fixtures");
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
    for name in [PROJECT, CHILD, UNKEYED] {
        PgProjects
            .create(&mut tx, &name.parse().expect("valid project name"))
            .await
            .expect("create project");
    }
    let mut instance = PgConfiguration
        .get(&mut tx)
        .await
        .expect("seeded configuration");
    instance.name = "signer.test".into();
    PgConfiguration
        .update(&mut tx, &instance)
        .await
        .expect("configure signer instance name");
    tx.commit().await.expect("commit signer fixtures");
}

async fn create(signer: &Signer, project: &str, expire_days: Option<u32>) -> CreateKeyResponse {
    signer
        .create_key(Request::new(CreateKeyRequest {
            project: project.into(),
            expire_days,
        }))
        .await
        .expect("generate a key")
        .into_inner()
}

async fn delete(signer: &Signer, project: &str) -> Result<DeleteKeyResponse, Status> {
    signer
        .delete_key(Request::new(DeleteKeyRequest {
            project: project.into(),
        }))
        .await
        .map(tonic::Response::into_inner)
}

fn apk_request(project: &str, key_id: i64, fingerprint: &str) -> SignApkV2DigestRequest {
    SignApkV2DigestRequest {
        project: project.into(),
        key_id,
        fingerprint: fingerprint.into(),
        purpose: ApkV2Purpose::Package.into(),
        sha256: vec![3; 32],
    }
}

async fn sign_apk(signer: &Signer, request: SignApkV2DigestRequest) -> Result<Vec<u8>, Status> {
    signer
        .sign_apk_v2_digest(Request::new(request))
        .await
        .map(|response| response.into_inner().signature)
}

async fn prepare(
    signer: &Signer,
    project: &str,
    created: Option<u32>,
) -> Result<PrepareSignatureResponse, Status> {
    signer
        .prepare_signature(Request::new(PrepareSignatureRequest {
            project: project.into(),
            r#type: SignatureType::Binary.into(),
            created,
        }))
        .await
        .map(tonic::Response::into_inner)
}
