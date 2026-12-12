use obsr_backend::{SigningError, SigningKeys};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::testing::TestDb;
use obsr_storage_client::sign::PublicKeyInfo;
use obsr_storage_client::sign::testing::TestSigner;

#[tokio::test]
async fn public_lookup_is_independent_of_signer_availability() {
    let test = TestDb::start().await;
    let signer = TestSigner::new().await.expect("test signer");
    let dir = tempfile::tempdir().expect("empty token directory");
    let keys = SigningKeys::new(
        test.db().clone(),
        "http://127.0.0.1:1",
        dir.path().join("absent"),
    )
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
            &NewSigningKey {
                fingerprint: &fingerprint,
                algorithm: &cert.algo,
                key_size: i32::try_from(cert.keysize).expect("RSA key size"),
                user_id: &cert.userid,
                public_key: signer.public_key(),
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("unused".into(), vec![1]),
        )
        .await
        .expect("install global certificate");
    tx.commit().await.expect("commit");
    let result = keys.public_key(&project).await.expect("global fallback");
    assert_eq!(result.armored, signer.public_key());
    assert_eq!(result.info.fingerprint, cert.fingerprint);
    assert_eq!(result.info.userid, cert.userid);
}
