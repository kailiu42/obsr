use std::fs;
use std::path::Path;
use std::time::Duration;

use ipnet::IpNet;
use obsr_config::components::ApiConfig;
use obsr_config::sections::DatabaseSslMode;
use obsr_config::{ConfigError, ConfigSource, EnvSource, FileSource, LoadOptions, load};
use tempfile::tempdir;

const API: &str = "\
database: {url: 'postgres://obsr@localhost/obsr', max_connections: 12, min_connections: 2, acquire_timeout: 5s}
redis: {url: 'redis://localhost:6379'}
public: {domain_mode: single, api_url: 'https://obsr.example.test'}
oidc:
  issuer: https://idp.example.test
  audiences: [old, remove-me]
  clock_skew: 30s
  jwks_cache_ttl: 10m
  client_logins: {FileClient: file-user}
";

fn load_api(yaml: &str, vars: &[(&str, &str)]) -> Result<ApiConfig, ConfigError> {
    let dir = tempdir().expect("temporary config directory");
    let path = dir.path().join("api.yaml");
    fs::write(&path, yaml).expect("write config");
    load(&LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::Vars(
            vars.iter()
                .map(|&(key, value)| (key.into(), value.into()))
                .collect(),
        ),
        ..LoadOptions::default()
    })
}

#[test]
fn typed_numbers_booleans_and_raw_numeric_looking_strings() {
    let config = load_api(
        API,
        &[
            ("OBSR__Database__MAX_CONNECTIONS", "0021"),
            ("OBSR__OIDC__INSECURE_ALLOW_HTTP_ISSUER", "true"),
            ("OBSR__REDIS__USERNAME", "0007"),
            ("OBSR__REDIS__PASSWORD", "test-password"),
            ("OBSR__OIDC__INTROSPECTION__CLIENT_ID", "00123"),
            ("OBSR__OIDC__INTROSPECTION__CLIENT_SECRET", "[literal"),
            ("UNRELATED_ENV", "ignored"),
        ],
    )
    .expect("typed env overrides");
    assert_eq!(config.database.max_connections.get(), 21);
    assert!(config.oidc.insecure_allow_http_issuer);
    assert_eq!(config.redis.username.as_deref(), Some("0007"));
    let introspection = config
        .oidc
        .introspection
        .expect("configured fallback client");
    assert_eq!(introspection.client_id, "00123");
    assert_eq!(introspection.client_secret.expose(), "[literal");
}

#[test]
fn database_tls_overrides_and_removed_url_file_use_config_paths() {
    let config = load_api(
        API,
        &[
            ("OBSR__DATABASE__SSL_MODE", "verify-ca"),
            ("OBSR__DATABASE__SSL_ROOT_CERT_FILE", "/example/ca.crt"),
        ],
    )
    .expect("load database TLS overrides");
    assert_eq!(config.database.ssl_mode, DatabaseSslMode::VerifyCa);
    assert_eq!(
        config.database.ssl_root_cert_file.as_deref(),
        Some(Path::new("/example/ca.crt"))
    );

    let error = load_api(API, &[("OBSR__DATABASE__URL_FILE", "not-echoed")])
        .expect_err("legacy URL_FILE is no longer supported");
    assert_eq!(error.issues()[0].path(), "database.url_file");
    assert!(error.issues()[0].reason().contains("unknown field"));
    assert!(!error.to_string().contains("not-echoed"));
}

#[test]
fn redis_tls_overrides_accept_a_private_ca_only_with_tls() {
    let ca = ("OBSR__REDIS__TLS_CA_CERT_FILE", "/example/redis-ca.crt");
    let config = load_api(API, &[("OBSR__REDIS__URL", "valkeys://localhost"), ca])
        .expect("load Redis TLS overrides");
    assert_eq!(
        config.redis.tls_ca_cert_file.as_deref(),
        Some(Path::new(ca.1))
    );

    let error = load_api(API, &[ca]).expect_err("plaintext Redis does not use a CA bundle");
    assert_eq!(error.issues()[0].path(), "redis.tls_ca_cert_file");
    assert_eq!(error.issues()[0].source(), &ConfigSource::Env(ca.0.into()));
}

#[test]
fn invalid_numbers_and_boolean_literals_are_not_coerced_or_echoed() {
    for (name, field, values) in [
        (
            "OBSR__DATABASE__MAX_CONNECTIONS",
            "database.max_connections",
            &["1.5", " 21", "4294967296", "sensitive-invalid-number"][..],
        ),
        (
            "OBSR__OIDC__INSECURE_ALLOW_HTTP_ISSUER",
            "oidc.insecure_allow_http_issuer",
            &["yes", "on", "TRUE", " true "][..],
        ),
    ] {
        for value in values {
            let error = load_api(API, &[(name, value)]).expect_err("invalid strict env scalar");
            assert_eq!(error.issues()[0].path(), field);
            assert_eq!(error.issues()[0].source(), &ConfigSource::Env(name.into()));
            if value.starts_with("sensitive-") {
                assert!(!error.to_string().contains(value));
                assert!(!format!("{error:?}").contains(value));
            }
        }
    }

    for value in ["yes", "on"] {
        let yaml = format!("{API}  insecure_allow_http_issuer: {value}\n");
        let error = load_api(&yaml, &[]).expect_err("invalid strict YAML boolean");
        assert_eq!(error.issues()[0].path(), "oidc.insecure_allow_http_issuer");
        assert!(error.issues()[0].reason().contains("true or false"));
    }
}

#[test]
fn whole_flow_lists_and_case_sensitive_maps_replace_file_values() {
    let config = load_api(
        API,
        &[
            ("OBSR__OIDC__AUDIENCES", "[obsr-api]"),
            ("OBSR__OIDC__CLIENT_LOGINS", "{ExactClientID: service-user}"),
        ],
    )
    .expect("valid flow overrides");
    assert_eq!(config.oidc.audiences, ["obsr-api"]);
    assert_eq!(
        config
            .oidc
            .client_logins
            .get("ExactClientID")
            .map(String::as_str),
        Some("service-user")
    );
    assert!(!config.oidc.client_logins.contains_key("FileClient"));
}

#[test]
fn api_signer_can_be_enabled_by_environment_alone() {
    let endpoint = "https://signer.example.test:9443/";
    let config = load_api(API, &[("OBSR__SIGNER__ENDPOINT", endpoint)]).expect("load signer");
    assert_eq!(
        config.signer.expect("enabled signer").endpoint.as_str(),
        endpoint
    );
}

#[test]
fn api_request_guard_settings_accept_environment_overrides() {
    let yaml = format!("{API}api:\n  trusted_proxies: [192.0.2.0/24]\n");
    let config = load_api(
        &yaml,
        &[
            ("OBSR__API__TRUSTED_PROXIES", r#"[10.0.0.0/8, "fd00::/8"]"#),
            ("OBSR__API__RATE_LIMIT__ENABLED", "false"),
            ("OBSR__API__MAX_BODY_SIZE", "1048576"),
            ("OBSR__API__OWNER_SEARCH__MAX_PACKAGE_LOOKUPS", "7"),
            ("OBSR__OIDC__IDENTITY_CACHE_TTL", "5m"),
        ],
    )
    .expect("valid request guard overrides");
    let expected: [IpNet; 2] =
        ["10.0.0.0/8", "fd00::/8"].map(|cidr| cidr.parse().expect("valid test CIDR"));
    assert_eq!(config.api.trusted_proxies, expected);
    assert!(!config.api.rate_limit.enabled);
    assert_eq!(config.api.max_body_size.get(), 1_048_576);
    assert_eq!(config.api.owner_search.max_package_lookups.get(), 7);
    assert_eq!(
        config.oidc.identity_cache_ttl.as_std(),
        Duration::from_secs(300)
    );
}

#[test]
fn invalid_paths_report_the_original_env_name() {
    for (name, path) in [
        ("OBSR__OIDC__AUDIENCESS", "oidc.audiencess"),
        (
            "OBSR__OIDC__AUDIENCESS__SUBFIELD",
            "oidc.audiencess.subfield",
        ),
        ("OBSR__OIDC__AUDIENCES__0", "oidc.audiences.0"),
        (
            "OBSR__OIDC__CLIENT_LOGINS__CLIENT",
            "oidc.client_logins.client",
        ),
        ("OBSR__DATABASE__URL__HOST", "database.url.host"),
        ("OBSR__OIDC__BAD-KEY", "oidc.bad-key"),
        ("OBSR__OIDC____MISSING", "oidc..missing"),
    ] {
        let error = load_api(API, &[(name, "value")]).expect_err("wrong environment path");
        assert_eq!(error.issues()[0].path(), path);
        assert_eq!(error.issues()[0].source(), &ConfigSource::Env(name.into()));
    }
}

#[test]
fn conflicts_between_parent_and_child_assignments_are_order_independent() {
    let parent = ("OBSR__OIDC", "{audiences: [other-api]}");
    let child = ("OBSR__OIDC__AUDIENCES", "[obsr-api]");
    for vars in [[parent, child], [child, parent]] {
        let error = load_api(API, &vars).expect_err("ambiguous whole/child override");
        assert!(error.issues()[0].reason().contains("child path"));
    }

    let error = load_api(API, &[child, ("OBSR__oidc__audiences", "[other-api]")])
        .expect_err("same normalized path");
    assert!(
        error.issues()[0]
            .reason()
            .contains("duplicate environment assignment")
    );
}

#[test]
fn flow_errors_retain_field_paths_and_indices_but_not_arbitrary_keys_or_values() {
    let marker = "sensitive-flow-payload";
    let name = "OBSR__OIDC";
    for (value, path, reason) in [
        (
            format!("{{claims: {{{marker}: bad}}}}"),
            "oidc.claims.<redacted>",
            "unknown field",
        ),
        (
            format!("{{audiences: [valid, {{{marker}: bad}}]}}"),
            "oidc.audiences[1]",
            "expected a string",
        ),
        (
            format!("{{issuer: 'invalid URL with {marker}'}}"),
            "oidc.issuer",
            "invalid value",
        ),
        (
            format!("{{audiences: [valid, {marker}}}"),
            "oidc",
            "invalid YAML",
        ),
    ] {
        let error = load_api(API, &[(name, &value)]).expect_err("invalid flow value");
        assert_eq!(error.issues()[0].path(), path);
        assert_eq!(error.issues()[0].source(), &ConfigSource::Env(name.into()));
        assert_eq!(error.issues()[0].reason(), reason);
        assert!(!error.to_string().contains(marker));
        assert!(!format!("{error:?}").contains(marker));
    }
}
