#![cfg(feature = "testing")]

use std::io::{ErrorKind, Write};

use obsr_config::sections::DatabaseSslMode;
use obsr_db::pool::{ConnectError, Db, DbOptions};
use obsr_db::testing::TestDb;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use tempfile::NamedTempFile;
use url::Url;

#[tokio::test]
async fn postgres_tls_verifies_the_configured_ca_and_requires_password_authentication() {
    let Some(fixture) = TestDb::empty_tls().await else {
        return;
    };
    let ca = fixture.ca_cert_path().expect("TLS fixture has a CA");
    let mut url = Url::parse(fixture.url()).expect("parse the TLS fixture URL");
    let password = url
        .password()
        .expect("TLS fixture has a password")
        .to_owned();
    url.set_password(None).expect("remove inline password");
    url.set_query(None);
    let options = DbOptions::new(url.as_str())
        .password(password)
        .ssl_mode(DatabaseSslMode::VerifyFull);

    let db = Db::connect(&options.clone().ssl_root_cert(ca))
        .await
        .expect("verify PostgreSQL server against the fixture CA and Docker host");
    let encrypted: bool =
        sqlx::query_scalar("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            .fetch_one(db.pool())
            .await
            .expect("read the current PostgreSQL session's TLS state");
    assert!(encrypted, "the verified connection must use TLS");
    db.pool().close().await;

    let wrong_ca = unrelated_ca();
    for (case, options) in [
        ("no root CA", options.clone()),
        (
            "unrelated root CA",
            options.clone().ssl_root_cert(wrong_ca.path()),
        ),
    ] {
        let error = Db::connect(&options).await.expect_err(case);
        match error {
            ConnectError::Connect(sqlx::Error::Tls(_)) => {}
            // SQLx's rustls backend reports peer verification failures during
            // the handshake as invalid-data I/O errors.
            ConnectError::Connect(sqlx::Error::Io(error))
                if error.kind() == ErrorKind::InvalidData
                    && error.to_string().contains("UnknownIssuer") => {}
            other => panic!("{case}: expected TLS verification failure, got {other:?}"),
        }
    }

    let wrong_password = Db::connect(
        &options
            .clone()
            .ssl_root_cert(ca)
            .password("wrong-test-password"),
    )
    .await
    .expect_err("SCRAM rejects the wrong password");
    assert!(
        matches!(&wrong_password, ConnectError::Connect(sqlx::Error::Database(error))
            if error.code().as_deref() == Some("28P01")),
        "expected SQLSTATE 28P01 with the wrong password, got {wrong_password:?}"
    );

    let plaintext = Db::connect(&options.ssl_mode(DatabaseSslMode::Disable))
        .await
        .expect_err("the Docker TLS fixture rejects plaintext even with the right password");
    assert!(
        matches!(&plaintext, ConnectError::Connect(sqlx::Error::Database(error))
            if error.code().as_deref() == Some("28000")),
        "expected SQLSTATE 28000 for plaintext, got {plaintext:?}"
    );
    fixture.close().await;
}

fn unrelated_ca() -> NamedTempFile {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let key = KeyPair::generate().expect("generate unrelated CA key");
    let cert = params
        .self_signed(&key)
        .expect("generate unrelated root CA");
    let mut file = NamedTempFile::new().expect("create temporary unrelated CA file");
    file.write_all(cert.pem().as_bytes())
        .expect("write unrelated root CA");
    file
}
