use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_config::{EnvSource, FileSource, LoadOptions, components::SignerConfig, load};
use obsr_db::{
    config::{ConfigurationRepository, PgConfiguration},
    pool::Db,
    sign::{PgSigningKeys, SigningKeyRepository},
    source::projects::{PgProjects, ProjectRepository},
    storage::{NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository},
    testing::TestDb,
};
use obsr_signer::{GlobalKeyMode, Signer, SignerSetupError};
use obsr_storage_client::sign::proto::{
    CreateKeyRequest, CreateKeyResponse, DeleteKeyRequest, DeleteKeyResponse, ExtendKeyRequest,
    HashAlgorithm, PrepareSignatureRequest, PrepareSignatureResponse, SignDigestRequest,
    SignatureType, sign_service_server::SignService,
};
use pgp::{
    composed::{KeyType, SecretKeyParamsBuilder},
    crypto::hash::HashAlgorithm as OpenPgpHash,
    types::{
        KeyDetails as _, KeyVersion, Mpi, Password, SignatureBytes, Timestamp, VerifyingKey as _,
    },
};
use rand::{SeedableRng as _, rngs::StdRng};
use time::{Duration, OffsetDateTime};
use tonic::{Code, Request, Status};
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
    let child = create(&a, CHILD, None).await;
    let old_request = SignDigestRequest {
        key_id: child.key_id,
        fingerprint: child.fingerprint,
        hash: HashAlgorithm::Sha256.into(),
        digest: vec![7; 32],
    };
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
    const USER_ID: &str = "Imported key <signer@example.test>";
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
    let digest = [7; 32];
    let signature = signer
        .sign_digest(Request::new(SignDigestRequest {
            key_id: encrypted.id,
            fingerprint,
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
