use std::net::Ipv4Addr;

use obsr_backend::{KeyOwner, SigningError, SigningKeys};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_storage_client::sign::PublicKeyInfo;
use obsr_storage_client::sign::testing::TestSigner;
use tokio::net::TcpSocket;

fn fixture_key<'a>(
    armored: &'a str,
    cert: &'a PublicKeyInfo,
    fingerprint: &'a str,
) -> NewSigningKey<'a> {
    NewSigningKey {
        fingerprint,
        algorithm: &cert.algo,
        key_size: i32::try_from(cert.keysize).expect("RSA key size"),
        user_id: &cert.userid,
        public_key: armored,
        ssl_certificate: None,
        expires_at: None,
    }
}

#[tokio::test]
async fn public_lookup_is_independent_of_signer_availability() {
    let test = TestDb::start().await;
    let signer = TestSigner::new().await.expect("test signer");
    let dir = tempfile::tempdir().expect("token directory");
    let token_path = dir.path().join("token");
    tokio::fs::write(&token_path, "test-token")
        .await
        .expect("write projected token");
    // Reserve the port without listening so the RPC fails at the endpoint, not at token lookup.
    let closed = TcpSocket::new_v4().expect("create TCP socket");
    closed
        .bind((Ipv4Addr::LOCALHOST, 0).into())
        .expect("reserve offline signer port");
    let address = closed.local_addr().expect("offline signer address");
    let keys = SigningKeys::new(test.db().clone(), &format!("http://{address}"), token_path)
        .expect("configure offline signer");
    let project = "A:B:C".parse().expect("project");
    assert!(matches!(
        keys.public_key(&project).await,
        Err(SigningError::NotFound)
    ));

    let cert = PublicKeyInfo::from_armored(signer.public_key()).expect("fixture certificate");
    let fingerprint = cert.fingerprint.replace(' ', "");
    let mut tx = test.db().pool().begin().await.expect("begin");
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            None,
            &fixture_key(signer.public_key(), &cert, &fingerprint),
            &WrappedSecret::new("unused".into(), vec![1]),
        )
        .await
        .expect("install global certificate");
    tx.commit().await.expect("commit");
    let result = keys.public_key(&project).await.expect("global fallback");
    assert!(matches!(result.owner, KeyOwner::Global));
    assert_eq!(result.armored, signer.public_key());
    assert_eq!(result.info.fingerprint, cert.fingerprint);
    assert_eq!(result.info.userid, cert.userid);

    let read_only = SigningKeys::read_only(test.db().clone());
    let result = read_only
        .public_key(&project)
        .await
        .expect("global fallback without a configured signer");
    assert!(matches!(result.owner, KeyOwner::Global));
    assert_eq!(result.owner.project(), None);
    assert_eq!(result.armored, signer.public_key());
    assert!(matches!(
        read_only.create_key(&project, None).await,
        Err(SigningError::NotConfigured)
    ));
    assert!(matches!(
        read_only.extend_key(&project, None).await,
        Err(SigningError::NotConfigured)
    ));
    assert!(matches!(
        read_only.delete_key(&project).await,
        Err(SigningError::NotConfigured)
    ));
    assert!(matches!(
        keys.create_key(&project, None).await,
        Err(SigningError::Unavailable)
    ));
    assert!(matches!(
        keys.delete_key(&project).await,
        Err(SigningError::Unavailable)
    ));
}

#[tokio::test]
async fn public_lookup_tracks_the_nearest_live_key_owner() {
    let test = TestDb::start().await;
    let signer = TestSigner::new().await.expect("test signer");
    let cert = PublicKeyInfo::from_armored(signer.public_key()).expect("fixture certificate");
    let fingerprint = cert.fingerprint.replace(' ', "");
    let key = fixture_key(signer.public_key(), &cert, &fingerprint);
    let secret = WrappedSecret::new("unused".into(), vec![1]);
    let pool = test.db().pool();
    let keys = SigningKeys::read_only(test.db().clone());

    let root = "A".parse().expect("root project name");
    let parent = "A:B".parse().expect("parent project name");
    let child = "A:B:C".parse().expect("child project name");
    let unrelated = "X:Y".parse().expect("unrelated project name");
    let mut tx = pool.begin().await.expect("begin project setup");
    for (kind, url) in [
        (ShardKind::Src, "http://source.test"),
        (ShardKind::Repo, "http://repo.test"),
    ] {
        PgStorageShards
            .register_shard(
                &mut tx,
                NewStorageShard {
                    kind,
                    name: "main",
                    internal_url: url,
                    external_url: url,
                    default: ShardDefault::Promote,
                },
            )
            .await
            .expect("register fixture shard");
    }
    let root_id = PgProjects
        .create(&mut tx, &root)
        .await
        .expect("create A")
        .id;
    let parent_id = PgProjects
        .create(&mut tx, &parent)
        .await
        .expect("create A:B")
        .id;
    let child_id = PgProjects
        .create(&mut tx, &child)
        .await
        .expect("create A:B:C")
        .id;
    for scope in [None, Some(root_id), Some(parent_id)] {
        PgSigningKeys
            .create_or_replace(&mut tx, scope, &key, &secret)
            .await
            .expect("install fixture key");
    }
    tx.commit().await.expect("commit project setup");

    let result = keys.public_key(&root).await.expect("A has its own key");
    assert_eq!(result.owner.project(), Some(&root));
    let result = keys.public_key(&child).await.expect("A:B:C inherits a key");
    assert_eq!(result.owner.project(), Some(&parent), "A:B is nearest");
    let result = keys
        .public_key(&unrelated)
        .await
        .expect("X:Y falls back to global");
    assert!(matches!(result.owner, KeyOwner::Global));

    let mut tx = pool.begin().await.expect("begin parent deletion");
    PgProjects
        .soft_delete(&mut tx, parent_id)
        .await
        .expect("delete A:B");
    tx.commit().await.expect("commit parent deletion");

    let result = keys.public_key(&child).await.expect("A:B:C still inherits");
    assert_eq!(result.owner.project(), Some(&root), "skip deleted A:B");

    let mut tx = pool.begin().await.expect("begin parent recreation");
    PgProjects
        .create(&mut tx, &parent)
        .await
        .expect("recreate A:B without a key");
    tx.commit().await.expect("commit parent recreation");

    let result = keys.public_key(&child).await.expect("A:B:C still inherits");
    assert_eq!(
        result.owner.project(),
        Some(&root),
        "recreated A:B does not inherit its previous key"
    );

    let mut tx = pool.begin().await.expect("begin child key installation");
    PgSigningKeys
        .create_or_replace(&mut tx, Some(child_id), &key, &secret)
        .await
        .expect("install A:B:C key");
    tx.commit().await.expect("commit child key installation");

    let result = keys
        .public_key(&child)
        .await
        .expect("A:B:C has its own key");
    assert_eq!(result.owner.project(), Some(&child));
}
