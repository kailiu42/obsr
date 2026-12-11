#![cfg(all(feature = "redis", feature = "testing"))]

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use obsr_config::components::SchedulerConfig;
use obsr_config::{EnvSource, FileSource, LoadOptions};
use obsr_db::redis::{Redis, RedisConnection, RedisOptions};
use obsr_db::testing::TestRedisTls;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use tempfile::NamedTempFile;

#[tokio::test]
async fn valkey_tls_uses_yaml_ca_and_acl_credentials_for_commands_and_pubsub() {
    let Some(fixture) = TestRedisTls::start().await else {
        return;
    };
    let password = password_file(fixture.password());
    let ca = fixture.ca_cert_path();
    let redis = client(&fixture, Some(password.path()), Some(ca));

    let heartbeat = r#"{"busy":true}"#;
    redis
        .set_heartbeat("worker", heartbeat)
        .await
        .expect("write heartbeat through the verified Valkey connection");
    let stored = redis
        .heartbeat("worker")
        .await
        .expect("read heartbeat through the verified Valkey connection");
    assert_eq!(stored.as_deref(), Some(heartbeat));

    let mut subscription = redis
        .subscribe("jobs")
        .await
        .expect("subscribe on a separate verified Valkey connection");
    let payload = b"job\0\xff";
    let receivers = redis
        .publish("jobs", payload)
        .await
        .expect("publish a binary payload through the verified Valkey connection");
    assert_eq!(receivers, 1);
    let message = tokio::time::timeout(Duration::from_secs(2), subscription.recv())
        .await
        .expect("Valkey should deliver a message to the acknowledged subscription")
        .expect("read binary payload from Valkey");
    assert_eq!(message.as_slice(), payload);
    drop(subscription);
    drop(redis);

    // Use the dedicated connection for failures so the command manager's
    // reconnect policy cannot turn a handshake error into a timeout.
    let other_ca = unrelated_ca();
    for (case, ca) in [("no CA", None), ("unrelated CA", Some(other_ca.path()))] {
        let error = client(&fixture, Some(password.path()), ca)
            .subscribe("jobs")
            .await
            .expect_err(case);
        assert!(
            error.is_io_error() && error.to_string().contains("UnknownIssuer"),
            "{case}: expected TLS issuer verification failure, got {error:?}"
        );
    }

    let wrong_password = password_file("wrong-test-password");
    for (case, password, code) in [
        ("wrong password", Some(wrong_password.path()), "WRONGPASS"),
        ("missing password", None, "NOAUTH"),
    ] {
        let error = client(&fixture, password, Some(ca))
            .subscribe("jobs")
            .await
            .expect_err(case);
        assert_eq!(
            error.code(),
            Some(code),
            "{case}: expected a Valkey authentication error after TLS, got {error:?}"
        );
    }
    fixture.close().await;
}

fn client(fixture: &TestRedisTls, password: Option<&Path>, ca: Option<&Path>) -> Redis {
    let mut yaml = NamedTempFile::new().expect("create Valkey integration test YAML file");
    writeln!(
        yaml,
        "database:\n  url: postgres://postgres@localhost/obsr\n\
         scheduler:\n  arch: x86_64\n  solv_cache_dir: /tmp/obsr-test\n\
         redis:\n  url: {}",
        fixture.url(),
    )
    .expect("write scheduler configuration");
    if password.is_some() {
        writeln!(yaml, "  username: {}", fixture.username()).expect("write Valkey ACL username");
    }
    for (key, path) in [("password_file", password), ("tls_ca_cert_file", ca)] {
        if let Some(path) = path {
            let path = serde_json::to_string(path).expect("quote the YAML path");
            writeln!(yaml, "  {key}: {path}").expect("write Valkey credential or CA path");
        }
    }
    let config = obsr_config::load::<SchedulerConfig>(&LoadOptions {
        file: FileSource::Path(yaml.path().to_owned()),
        env: EnvSource::None,
        ..LoadOptions::default()
    })
    .expect("load scheduler Valkey settings from YAML");
    Redis::with_connection(
        &RedisConnection::from(&config.redis),
        RedisOptions::default(),
    )
    .expect("configure Valkey connection from scheduler settings")
}

fn password_file(password: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("create Valkey test password file");
    writeln!(file, "{password}").expect("write Valkey test password");
    file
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
