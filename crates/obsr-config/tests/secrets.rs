use std::fs;
use std::path::Path;

use obsr_config::components::{AdminConfig, ApiConfig, KeyBackend, SchedulerConfig, SignerConfig};
use obsr_config::sections::DatabaseSslMode;
use obsr_config::{
    Component, ConfigSource, EnvSource, FileSource, LoadOptions, SecretFiles, check, load,
};
use tempfile::tempdir;

const DATABASE: &str = "\
database:
  url: postgres://obsr@localhost/obsr
  max_connections: 12
  min_connections: 2
  acquire_timeout: 5s
";

const SCHEDULER: &str = "\
scheduler: {arch: x86_64, solv_cache_dir: /var/cache/obsr/solv}
redis:
  url: redis://localhost
  username: obsr
";

const WEB_API: &str = "\
public:
  domain_mode: single
  api_url: https://api.example.test
redis:
  url: redis://localhost
oidc:
  issuer: https://idp.example.test
  audiences: [obsr]
  clock_skew: 15s
  jwks_cache_ttl: 10m
  web_client:
    client_id: obsr-web
    scopes: [openid]
";

const WEB_CLIENT_SECRET: (&str, &str) = ("OBSR__OIDC__WEB_CLIENT__CLIENT_SECRET", "test-secret");
const SESSION_KEYS: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
    AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

fn options(dir: &Path, yaml: &str, vars: &[(&str, &str)]) -> LoadOptions {
    let config = dir.join("component.yaml");
    fs::write(&config, yaml).expect("write config");
    LoadOptions {
        file: FileSource::Path(config),
        env: EnvSource::Vars(
            vars.iter()
                .map(|&(key, value)| (key.into(), value.into()))
                .collect(),
        ),
        secret_files: SecretFiles::Read,
    }
}

#[test]
fn secret_file_strips_only_one_line_ending_and_formats_redacted() {
    let dir = tempdir().expect("temporary secret directory");
    let path = dir.path().join("password");
    fs::write(&path, "secret-file-marker\n\n").expect("write secret");
    let yaml = format!(
        "database:\n  url: postgres://obsr@localhost/obsr\n  password_file: '{}'\n  \
         ssl_mode: verify-full\n  ssl_root_cert_file: /example/ca.crt\n",
        path.display()
    );
    let config = load::<AdminConfig>(&options(dir.path(), &yaml, &[])).expect("valid secret file");
    assert_eq!(config.database.ssl_mode, DatabaseSslMode::VerifyFull);
    assert_eq!(
        config.database.ssl_root_cert_file.as_deref(),
        Some(Path::new("/example/ca.crt"))
    );
    let secret = config.database.password.expect("loaded file password");
    assert_eq!(secret.expose(), "secret-file-marker\n");
    assert_eq!(format!("{secret}"), "***");
    assert_eq!(format!("{secret:?}"), "***");
}

#[test]
fn missing_empty_or_non_utf8_secret_files_fail_without_revealing_the_path() {
    let dir = tempdir().expect("temporary secret directory");
    let path = dir.path().join("sensitive-path-marker");
    let yaml = format!("{DATABASE}  password_file: '{}'\n", path.display());
    let opts = options(dir.path(), &yaml, &[]);
    for (bytes, reason) in [
        (None, "secret file not found"),
        (Some(&b""[..]), "secret file is empty"),
        (Some(&b"\r\n"[..]), "secret file is empty"),
        (Some(&[0xff][..]), "secret file must contain UTF-8 text"),
    ] {
        if let Some(bytes) = bytes {
            fs::write(&path, bytes).expect("write invalid secret data");
        }
        let error = load::<AdminConfig>(&opts).expect_err("invalid secret file");
        assert_eq!(error.issues()[0].path(), "database.password_file");
        assert_eq!(error.issues()[0].reason(), reason);
        assert!(!error.to_string().contains("sensitive-path-marker"));
        assert!(!format!("{error:?}").contains("sensitive-path-marker"));
    }
}

#[test]
fn plaintext_secret_in_yaml_is_rejected_even_when_shadowed() {
    let dir = tempdir().expect("temporary secret directory");
    let yaml = format!("{DATABASE}  password: yaml-secret-marker\n");
    for vars in [&[][..], &[("OBSR__DATABASE__PASSWORD", "replacement")][..]] {
        let error = load::<AdminConfig>(&options(dir.path(), &yaml, vars))
            .expect_err("plaintext YAML secret");
        assert_eq!(error.issues()[0].path(), "database.password");
        assert!(matches!(
            error.issues()[0].source(),
            ConfigSource::File { .. }
        ));
        assert!(error.issues()[0].reason().contains("plaintext secrets"));
        assert!(!error.to_string().contains("yaml-secret-marker"));
    }
}

#[test]
fn direct_env_values_override_a_file_path_without_reading_it() {
    let dir = tempdir().expect("temporary secret directory");
    let missing = dir.path().join("not-mounted");
    let yaml = format!("{DATABASE}  password_file: '{}'\n", missing.display());
    for vars in [
        [("OBSR__DATABASE__PASSWORD", "0042")],
        [("OBSR__DATABASE", "{password: '0042'}")],
    ] {
        let opts = options(dir.path(), &yaml, &vars);
        let config =
            load::<AdminConfig>(&opts).expect("higher layer supersedes the unreadable file");
        assert_eq!(
            config
                .database
                .password
                .expect("password override")
                .expose(),
            "0042"
        );
        assert!(!format!("{opts:?}").contains("0042"));
    }
}

#[test]
fn web_session_key_file_retains_the_separator_between_keys() {
    let dir = tempdir().expect("temporary secret directory");
    let path = dir.path().join("session-keys");
    fs::write(&path, format!("{SESSION_KEYS}\n")).expect("write session key file");
    let yaml = format!(
        "{DATABASE}{WEB_API}    session_keys_file: '{}'\n",
        path.display()
    );
    let config = load::<ApiConfig>(&options(dir.path(), &yaml, &[WEB_CLIENT_SECRET]))
        .expect("load mounted session key file");
    let web_client = config.oidc.web_client.expect("configured Web UI client");
    assert_eq!(
        web_client.session_keys.expect("session keys").expose(),
        SESSION_KEYS
    );
}

#[test]
fn web_session_keys_accept_direct_environment_text_but_not_plaintext_yaml() {
    let dir = tempdir().expect("temporary secret directory");
    let vars = [
        WEB_CLIENT_SECRET,
        ("OBSR__OIDC__WEB_CLIENT__SESSION_KEYS", SESSION_KEYS),
    ];
    let config = load::<ApiConfig>(&options(dir.path(), &format!("{DATABASE}{WEB_API}"), &vars))
        .expect("load session keys from the environment");
    let web_client = config.oidc.web_client.expect("configured Web UI client");
    assert_eq!(
        web_client.session_keys.expect("session keys").expose(),
        SESSION_KEYS
    );

    let yaml = format!("{DATABASE}{WEB_API}    session_keys: plaintext-key-marker\n");
    let error = load::<ApiConfig>(&options(dir.path(), &yaml, &[WEB_CLIENT_SECRET]))
        .expect_err("reject plaintext session keys in YAML");
    assert_eq!(error.issues()[0].path(), "oidc.web_client.session_keys");
    assert_eq!(
        error.issues()[0].reason(),
        "plaintext secrets are not allowed in YAML"
    );
    assert!(!error.to_string().contains("plaintext-key-marker"));
}

#[test]
fn redis_password_uses_the_effective_secret_source() {
    let dir = tempdir().expect("temporary secret directory");
    let path = dir.path().join("redis-password");
    let yaml = format!(
        "{DATABASE}{SCHEDULER}  password_file: '{}'\n",
        path.display()
    );
    fs::write(&path, "file-password-test-only\n").expect("write the Redis password");
    let config =
        load::<SchedulerConfig>(&options(dir.path(), &yaml, &[])).expect("load Redis secret file");
    let secret = config.redis.password.expect("Redis password from file");
    assert_eq!(secret.expose(), "file-password-test-only");
    assert_eq!(format!("{secret:?}"), "***");

    fs::remove_file(path).expect("unmount the Redis password");
    let mut opts = options(dir.path(), &yaml, &[]);
    let error = load::<SchedulerConfig>(&opts).expect_err("missing Redis password file");
    assert_eq!(error.issues()[0].path(), "redis.password_file");
    assert_eq!(error.issues()[0].reason(), "secret file not found");
    opts.secret_files = SecretFiles::PathOnly;
    check(Component::Scheduler, &opts).expect("path-only validation permits an unmounted secret");

    let override_path = dir.path().join("redis-override");
    fs::write(&override_path, "override-file-test-only").expect("write Redis password override");
    let override_path = override_path.to_str().expect("UTF-8 temporary path");
    for (variable, value, expected) in [
        (
            "OBSR__REDIS__PASSWORD_FILE",
            override_path,
            "override-file-test-only",
        ),
        ("OBSR__REDIS__PASSWORD", "0042", "0042"),
    ] {
        let opts = options(dir.path(), &yaml, &[(variable, value)]);
        let config =
            load::<SchedulerConfig>(&opts).expect("environment supersedes the missing file");
        assert_eq!(
            config
                .redis
                .password
                .expect("Redis password override")
                .expose(),
            expected
        );
    }
}

#[test]
fn redis_rejects_an_inline_yaml_password_even_if_overridden() {
    let dir = tempdir().expect("temporary secret directory");
    let yaml = format!("{DATABASE}{SCHEDULER}  password: must-not-echo\n");
    let opts = options(
        dir.path(),
        &yaml,
        &[("OBSR__REDIS__PASSWORD", "replacement")],
    );
    let error = load::<SchedulerConfig>(&opts).expect_err("plaintext Redis password in YAML");
    assert_eq!(error.issues()[0].path(), "redis.password");
    assert!(error.issues()[0].reason().contains("plaintext secrets"));
    assert!(!error.to_string().contains("must-not-echo"));
    assert!(!format!("{error:?}").contains("must-not-echo"));
}

#[test]
fn same_layer_secret_aliases_conflict_before_any_file_is_opened() {
    let dir = tempdir().expect("temporary secret directory");
    let direct = ("OBSR__DATABASE__PASSWORD", "secret-env-marker");
    let path = ("OBSR__DATABASE__PASSWORD_FILE", "secret-path-marker");
    let flow = (
        "OBSR__DATABASE",
        "{password: secret-env-marker, password_file: secret-path-marker}",
    );
    for vars in [&[direct, path][..], &[path, direct][..], &[flow][..]] {
        let error = load::<AdminConfig>(&options(dir.path(), DATABASE, vars))
            .expect_err("both secret aliases set in env");
        assert_eq!(error.issues()[0].path(), "database.password_file");
        assert!(error.issues()[0].reason().contains("duplicate field"));
        for marker in ["secret-env-marker", "secret-path-marker"] {
            assert!(!error.to_string().contains(marker));
            assert!(!format!("{error:?}").contains(marker));
        }
    }

    let yaml =
        format!("{DATABASE}  password: secret-value-marker\n  password_file: secret-path-marker\n");
    let error = load::<AdminConfig>(&options(dir.path(), &yaml, &[]))
        .expect_err("both secret aliases set in file");
    assert_eq!(error.issues()[0].path(), "database.password_file");
    assert!(error.issues()[0].reason().contains("duplicate field"));
}

#[test]
fn path_only_check_validates_paths_without_creating_loadable_secrets() {
    let dir = tempdir().expect("temporary secret directory");
    let missing = dir.path().join("not-mounted");
    let yaml = format!("{DATABASE}  password_file: '{}'\n", missing.display());
    let mut opts = options(dir.path(), &yaml, &[]);
    opts.secret_files = SecretFiles::PathOnly;
    check(Component::Admin, &opts).expect("secret mount need not exist in validation mode");
    let error = load::<AdminConfig>(&opts).expect_err("runtime load must read the secret");
    assert!(
        error.issues()[0]
            .reason()
            .contains("only supported by check")
    );

    for path in ["", "nul\0byte"] {
        opts.env = EnvSource::Vars(vec![("OBSR__DATABASE__PASSWORD_FILE".into(), path.into())]);
        let error =
            check(Component::Admin, &opts).expect_err("path must be valid even in validation mode");
        assert_eq!(error.issues()[0].path(), "database.password_file");
    }
}

#[test]
fn signer_secret_aliases_work_under_the_tagged_backend() {
    let dir = tempdir().expect("temporary secret directory");
    let missing = dir.path().join("not-mounted");
    let yaml = format!(
        "{DATABASE}signer:
  listen: '127.0.0.1:9443'
  key_backend:
    type: envelope
    kek_file: '{}'
  max_concurrency: 4
  key_cache_ttl: 5m
  service_auth:
    allowed_service_accounts: [system:serviceaccount:obsr:obsr-repostore]
",
        missing.display()
    );
    let opts = options(
        dir.path(),
        &yaml,
        &[("OBSR__SIGNER__KEY_BACKEND", "{kek: signer-override}")],
    );
    let config =
        load::<SignerConfig>(&opts).expect("merge tagged backend and replace the file secret");
    let KeyBackend::Envelope { kek } = config.signer.key_backend else {
        panic!("expected signer envelope backend");
    };
    assert_eq!(kek.expose(), "signer-override");
}
