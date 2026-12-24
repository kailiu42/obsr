use std::fs;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::SignerConfig, load};
use obsr_db::{
    config::{ConfigurationRepository, PgConfiguration},
    pool::Db,
    sign::{PgSigningKeys, PublicSigningKey, SigningKeyRepository},
    source::projects::{PgProjects, ProjectRepository},
    storage::{NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository},
    testing::TestDb,
};
use obsr_signer::{GlobalKeyMode, Signer, SignerSetupError};
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::openpgp::user_certification;
use obsr_storage_client::sign::proto::{
    ApkV2Purpose, CreateKeyRequest, CreateKeyResponse, DeleteKeyRequest, DeleteKeyResponse,
    ExtendKeyRequest, HashAlgorithm, PrepareSignatureRequest, PrepareSignatureResponse,
    SignApkV2DigestRequest, SignDigestRequest, SignatureType, sign_service_server::SignService,
};
use pgp::{
    composed::{Deserializable, KeyType, SecretKeyParamsBuilder, SignedPublicKey},
    crypto::hash::HashAlgorithm as OpenPgpHash,
    packet::{Signature, Subpacket, SubpacketData},
    types::{
        ExpirationDuration, KeyDetails as _, KeyVersion, Mpi, Password, PublicParams,
        SignatureBytes, Tag, Timestamp, VerifyingKey as _,
    },
};
use rand::{SeedableRng as _, rngs::StdRng};
use rsa::pkcs1::DecodeRsaPublicKey as _;
use time::{Duration, OffsetDateTime};
use tonic::{Code, Request, Status};
use x509_parser::{parse_x509_certificate, pem::parse_x509_pem};
use zeroize::Zeroizing;

const PROJECT: &str = "Signing";
const CHILD: &str = "Signing:Child";
const UNKEYED: &str = "Unkeyed";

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
    {
        let mut conn = db
            .pool()
            .acquire()
            .await
            .expect("inspect newly created project key");
        let key = PgSigningKeys
            .public_key(&mut conn, created.key_id)
            .await
            .expect("read project key")
            .expect("project key exists");
        assert_project_certificate(&key, Duration::days(1));
    }
    let inherited = prepare(&signer, CHILD, Some(0))
        .await
        .expect("prepare with parent key and auto-extend");
    assert_eq!(inherited.fingerprint, created.fingerprint);
    assert_eq!(inherited.key_id, created.key_id);
    assert_ne!(
        inherited.public_key, created.public_key,
        "auto-extension re-signs the user ID"
    );

    let key = {
        let mut conn = db.pool().acquire().await.expect("inspect stored key");
        PgSigningKeys
            .public_key(&mut conn, inherited.key_id)
            .await
            .expect("read key")
            .expect("key exists")
    };
    assert_eq!(key.user_id, "Signing OBS Project <Signing@signer.test>");
    assert!(
        key.expires_at.expect("auto-extended expiration") - OffsetDateTime::now_utc()
            > Duration::days(799)
    );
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
    let extended = signer
        .extend_key(Request::new(ExtendKeyRequest {
            project: PROJECT.into(),
            days: Some(45),
        }))
        .await
        .expect("extend the project's own key")
        .into_inner();
    assert_eq!(extended.fingerprint, sign.fingerprint);
    assert_ne!(extended.public_key, inherited.public_key);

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
    let mut fixture = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V4)
        .key_type(KeyType::Rsa(2048))
        .primary_user_id(USER_ID.to_owned())
        .can_sign(true)
        .can_certify(true)
        .created_at(Timestamp::from_secs(CREATED))
        .build()
        .expect("configure fixture secret")
        .generate(&mut rng)
        .expect("generate fixture secret");
    let fingerprint = hex::encode_upper(fixture.fingerprint().as_bytes());

    let test = TestDb::start().await;
    seed_projects(test.db()).await;
    let dir = tempfile::tempdir().expect("temporary signer config");
    let signer = load_signer(test.db(), dir.path(), "import", &[3; 32]);
    let plain_path = dir.path().join("plain.asc");
    let plain_armor = Zeroizing::new(
        fixture
            .to_armored_string(Default::default())
            .expect("armor plain secret"),
    );
    write_private(&plain_path, plain_armor.as_bytes());
    drop(plain_armor);

    fixture
        .primary_key
        .set_password(&mut rng, &Password::from(PASSPHRASE))
        .expect("encrypt fixture secret");
    let encrypted_path = dir.path().join("encrypted.asc");
    let encrypted_armor = fixture
        .to_armored_string(Default::default())
        .expect("armor encrypted secret");
    write_private(&encrypted_path, encrypted_armor.as_bytes());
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
        let armor = Zeroizing::new(
            fixture
                .to_armored_string(Default::default())
                .expect("armor expiring secret"),
        );
        write_private(file, armor.as_bytes());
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
",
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
