use std::{
    io::Write,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    path::Path,
    time::Duration,
};

use obsr_config::{
    Component, ConfigError, EnvSource, FileSource, LoadOptions, SecretFiles, check,
    components::{
        AdminConfig, ApiConfig, DispatcherConfig, DispatcherSettings, SignerConfig,
        SizingDimension, SrcstoreConfig,
    },
    load,
    sections::{DatabaseSslMode, DomainMode, LogFormat},
};
use obsr_model::types::SizingMode;
use serde_json::{Value, json};
use tempfile::{NamedTempFile, tempdir};

const DATABASE: &str = "\
database:
  url: postgresql://obsr@postgres.example.test/obsr
  max_connections: 8
  min_connections: 1
  acquire_timeout: 5s
";

const REDIS: &str = "\
redis:
  url: rediss://valkey.example.test/0
";

const OIDC: &str = "\
oidc:
  issuer: https://idp.example.test/realms/obsr
  audiences: [obsr]
  clock_skew: 15s
  jwks_cache_ttl: 10m
";

const INTROSPECTION: &str = "  introspection:\n    client_id: obsr-introspection\n";

const WEB_CLIENT: &str = concat!(
    "  web_client:\n",
    "    client_id: test-web-client\n",
    "    client_secret_file: /run/secrets/obsr/test-client-secret\n",
);

const DISPATCHER: &str = "  roles_claim: roles
dispatcher:
  listen: 0.0.0.0:9101
  capability:
    signing_kid: dispatcher-current
    signing_key_file: /run/secrets/obsr/signing-key.pem
    verification_keys:
      - kid: dispatcher-current
        public_key_file: /etc/obsr/capability/current.pub.pem
";

const PUBLISHER: &str = "\
publisher:
  data_dir: /var/lib/obsr/repo
  createrepo_c: /usr/bin/createrepo_c
  modifyrepo_c: /usr/bin/modifyrepo_c
  max_concurrency: 4
  signer_endpoint: https://signer.example.test
";

const SINGLE: &str = "\
public:
  domain_mode: single
  api_url: https://api.example.test
";

const SPLIT: &str = "\
public:
  api_url: https://api.example.test
  ui_url: https://build.example.test
";

const STORAGE: &str = "\
storage:
  listen: '[::]:9100'
  shard: storage-1
  data_dir: /var/lib/obsr/storage
  internal_url: http://storage.obsr.svc:9100/
  external_url: https://storage.example.test/
  service_auth:
    allowed_service_accounts: [system:serviceaccount:obsr:api]
";

fn write_config(yaml: &str) -> (NamedTempFile, LoadOptions) {
    let mut file = NamedTempFile::new().expect("create a temporary config file");
    file.write_all(yaml.as_bytes()).expect("write test config");
    let options = LoadOptions {
        file: FileSource::Path(file.path().to_owned()),
        env: EnvSource::None,
        secret_files: SecretFiles::Read,
    };
    (file, options)
}

fn check_yaml(component: Component, yaml: &str) -> Result<(), ConfigError> {
    let (_file, mut options) = write_config(yaml);
    options.secret_files = SecretFiles::PathOnly;
    check(component, &options)
}

fn dispatcher_signing_key_env() -> (String, String) {
    (
        "OBSR__DISPATCHER__CAPABILITY__SIGNING_KEY".into(),
        "test-signing-key".into(),
    )
}

fn assert_failure(result: Result<(), ConfigError>, path: &str) -> ConfigError {
    let error = result.expect_err("invalid configuration should be rejected");
    assert!(
        error.to_string().contains(path),
        "expected error at {path}, got: {error}"
    );
    error
}

#[test]
fn api_defaults_keep_separate_domains_and_enable_probes() {
    let (_file, options) = write_config(&format!("{DATABASE}{REDIS}{SPLIT}{OIDC}"));
    let config = load::<ApiConfig>(&options).expect("load API configuration with omitted defaults");
    assert_eq!(config.public.domain_mode, DomainMode::Split);
    assert!(config.signer.is_none());
    assert_eq!(config.api.listen, SocketAddr::from(([0, 0, 0, 0], 8080)));
    assert_eq!(config.probes.listen, SocketAddr::from(([0, 0, 0, 0], 9464)));
    assert_eq!(config.log.format, LogFormat::Auto);
    assert_eq!(config.oidc.claims.login, "preferred_username");
    assert_eq!(config.oidc.claims.groups, "groups");
    assert!(config.oidc.global_roles.admin.is_empty());
    assert_eq!(NonZeroUsize::get(config.api.max_body_size), 16_777_216);
    assert!(config.api.trusted_proxies.is_empty());
    let rate_limit = config.api.rate_limit;
    assert!(rate_limit.enabled);
    let authenticated = rate_limit.authenticated;
    let anonymous = rate_limit.anonymous;
    assert_eq!(
        [authenticated.per_second, authenticated.burst].map(NonZeroU32::get),
        [50, 200]
    );
    assert_eq!(
        [anonymous.per_second, anonymous.burst].map(NonZeroU32::get),
        [10, 50]
    );
    let owner_search = config.api.owner_search;
    assert_eq!(owner_search.max_fact_rows.get(), 50_000);
    assert_eq!(owner_search.max_projects.get(), 1_000);
    assert_eq!(owner_search.max_package_lookups.get(), 2_000);
    assert_eq!(
        config.oidc.identity_cache_ttl.as_std(),
        Duration::from_secs(60)
    );
    assert!(config.oidc.ca_file.is_none());
}

#[test]
fn api_signer_section_is_optional_and_validated() {
    let api = format!("{DATABASE}{REDIS}{SPLIT}{OIDC}signer:");
    for endpoint in ["http://obsr-signer:9443/", "https://signer.example.test/"] {
        let (_file, options) = write_config(&format!("{api}\n  endpoint: {endpoint}\n"));
        let config = load::<ApiConfig>(&options).expect("valid signer endpoint");
        assert_eq!(
            config.signer.expect("configured signer").endpoint.as_str(),
            endpoint
        );
    }
    for endpoint in [
        "ftp://signer.example.test",
        "unix:/run/signer.sock",
        "not-a-url",
    ] {
        let yaml = format!("{api}\n  endpoint: {endpoint}\n");
        assert_failure(check_yaml(Component::Api, &yaml), "signer.endpoint");
    }
    assert_failure(
        check_yaml(Component::Api, &format!("{api} {{}}\n")),
        "signer",
    );
    let yaml = format!("{api}\n  endpoint: https://signer.example.test\n  token_file: /token\n");
    assert_failure(check_yaml(Component::Api, &yaml), "signer.token_file");
}

#[test]
fn api_limits_require_positive_values_and_complete_quotas() {
    let base = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}api:\n");
    let zero_body = format!("{base}  max_body_size: 0\n");
    assert_failure(check_yaml(Component::Api, &zero_body), "api.max_body_size");

    for bucket in ["authenticated", "anonymous"] {
        for (quota, field) in [
            ("per_second: 0, burst: 1", "per_second"),
            ("per_second: 1, burst: 0", "burst"),
            ("per_second: 1", "burst"),
            ("burst: 1", "per_second"),
        ] {
            let yaml = format!("{base}  rate_limit:\n    {bucket}: {{{quota}}}\n");
            assert_failure(
                check_yaml(Component::Api, &yaml),
                &format!("api.rate_limit.{bucket}.{field}"),
            );
        }
    }
}

#[test]
fn api_owner_search_overrides_only_supplied_limits() {
    let (_file, options) = write_config(&format!(
        "{DATABASE}{REDIS}{SINGLE}{OIDC}api:\n  owner_search: {{max_projects: 5}}\n"
    ));
    let config = load::<ApiConfig>(&options).expect("load partial owner search limits");
    let limits = config.api.owner_search;
    assert_eq!(limits.max_fact_rows.get(), 50_000);
    assert_eq!(limits.max_projects.get(), 5);
    assert_eq!(limits.max_package_lookups.get(), 2_000);
}

#[test]
fn api_owner_search_rejects_zero_and_unknown_limits() {
    let base = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}api:\n  owner_search:\n");
    for (field, value) in [
        ("max_fact_rows", 0),
        ("max_projects", 0),
        ("max_package_lookups", 0),
        ("max_rows", 1),
    ] {
        let yaml = format!("{base}    {field}: {value}\n");
        assert_failure(
            check_yaml(Component::Api, &yaml),
            &format!("api.owner_search.{field}"),
        );
    }
}

#[test]
fn trusted_proxy_errors_identify_the_entry_without_echoing_it() {
    for input in ["10.0.0.5/8", "0.0.0.0/0", "::/0", "10.0.0.1", "bogus"] {
        let yaml = format!(
            "{DATABASE}{REDIS}{SINGLE}{OIDC}api:\n  trusted_proxies: ['192.0.2.0/24', '{input}']\n"
        );
        let error = assert_failure(check_yaml(Component::Api, &yaml), "api.trusted_proxies[1]");
        assert!(!error.to_string().contains(input), "{error}");
        assert!(!format!("{error:?}").contains(input), "{error:?}");
    }
}

#[test]
fn public_web_ui_must_match_the_domain_mode() {
    for public in [
        "public:\n  api_url: https://api.example.test\n",
        "public:\n  api_url: https://api.example.test\n  ui_url: https://API.example.test.:8443/ui\n",
        "public:\n  domain_mode: single\n  api_url: https://api.example.test\n  ui_url: https://ui.example.test\n",
    ] {
        assert_failure(
            check_yaml(Component::Api, &format!("{DATABASE}{REDIS}{public}{OIDC}")),
            "public.ui_url",
        );
    }
    check_yaml(Component::Api, &format!("{DATABASE}{REDIS}{SINGLE}{OIDC}"))
        .expect("single-domain mode needs no separate UI URL");
}

#[test]
fn an_http_issuer_requires_an_explicit_opt_in_and_audience() {
    let http = OIDC.replace("https://", "http://");
    let no_audience = http.replace("audiences: [obsr]", "audiences: []");
    let error = assert_failure(
        check_yaml(
            Component::Api,
            &format!("{DATABASE}{REDIS}{SINGLE}{no_audience}"),
        ),
        "oidc.issuer",
    );
    assert!(error.to_string().contains("oidc.audiences"), "{error}");

    let opt_in = "  insecure_allow_http_issuer: true\n";
    check_yaml(
        Component::Api,
        &format!("{DATABASE}{REDIS}{SINGLE}{http}{opt_in}"),
    )
    .expect("HTTP works when deliberately enabled");

    let ftp = OIDC.replace("https://", "ftp://");
    assert_failure(
        check_yaml(
            Component::Api,
            &format!("{DATABASE}{REDIS}{SINGLE}{ftp}{opt_in}"),
        ),
        "oidc.issuer",
    );
}

#[test]
fn dispatcher_auth_uses_the_same_issuer_rules_but_its_own_role_settings() {
    let http = OIDC.replace("https://", "http://");
    assert_failure(
        check_yaml(
            Component::Dispatcher,
            &format!("{DATABASE}{REDIS}{http}{DISPATCHER}"),
        ),
        "oidc.issuer",
    );

    let (_file, mut options) = write_config(&format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}"));
    options.env = EnvSource::Vars(vec![dispatcher_signing_key_env()]);
    let config = load::<DispatcherConfig>(&options).expect("load dispatcher configuration");
    assert_eq!(config.oidc.worker_role, "obsr-worker");
    assert!(config.oidc.ca_file.is_none());
    assert_eq!(
        config.dispatcher.keepalive_interval.as_std(),
        Duration::from_secs(30)
    );
    assert_eq!(
        config.dispatcher.max_connection_age.as_std(),
        Duration::from_secs(45 * 60)
    );
    assert_eq!(
        config.dispatcher.heartbeat_ttl.as_std(),
        Duration::from_secs(45)
    );
    assert_eq!(
        config.dispatcher.heartbeat_interval(),
        Duration::from_secs(15)
    );
    assert_eq!(
        config.dispatcher.lease_duration.as_std(),
        Duration::from_secs(300)
    );
    assert!(config.dispatcher.tls.is_none());
    assert_eq!(
        config.dispatcher.secure_sandboxes,
        DispatcherSettings::DEFAULT_SECURE_SANDBOXES
    );
    assert!(config.dispatcher.is_secure_sandbox("kvm"));
    assert!(!config.dispatcher.is_secure_sandbox("KVM"));
    assert!(!config.dispatcher.is_secure_sandbox("lxc"));

    let with_api_claims = format!("{DATABASE}{REDIS}{OIDC}  claims: {{}}\n{DISPATCHER}");
    assert_failure(
        check_yaml(Component::Dispatcher, &with_api_claims),
        "oidc.claims",
    );
}

#[test]
fn dispatcher_secure_sandboxes_replace_lower_layers_even_when_empty() {
    for (file, env, expected) in [
        ("[kvm]", None, &["kvm"][..]),
        ("[zvm]", Some("[kvm, xen]"), &["kvm", "xen"]),
        ("[]", None, &[]),
        ("[kvm]", Some("[]"), &[]),
    ] {
        let (_file, mut options) = write_config(&format!(
            "{DATABASE}{REDIS}{OIDC}{DISPATCHER}  secure_sandboxes: {file}\n"
        ));
        let mut vars = vec![dispatcher_signing_key_env()];
        if let Some(value) = env {
            vars.push(("OBSR__DISPATCHER__SECURE_SANDBOXES".into(), value.into()));
        }
        options.env = EnvSource::Vars(vars);
        let settings = load::<DispatcherConfig>(&options)
            .expect("load sandbox list")
            .dispatcher;
        assert_eq!(settings.secure_sandboxes, expected);
        for name in DispatcherSettings::DEFAULT_SECURE_SANDBOXES {
            assert_eq!(settings.is_secure_sandbox(name), expected.contains(&name));
        }
    }
}

#[test]
fn dispatcher_sizing_loads_pool_overrides_without_enforcing_unlisted_pools() {
    let sizing = "
  sizing:
    pools:
      canary:
        mode: enforce
        enforce: [memory, disk, jobs]
      observation:
        mode: shadow
";
    let (_file, mut options) =
        write_config(&format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}{sizing}"));
    options.env = EnvSource::Vars(vec![
        dispatcher_signing_key_env(),
        (
            "OBSR__DISPATCHER__SIZING__TELEMETRY_RETENTION_DAYS".into(),
            "120".into(),
        ),
    ]);
    let sizing = load::<DispatcherConfig>(&options)
        .expect("load per-pool sizing settings")
        .dispatcher
        .sizing;
    assert_eq!(sizing.telemetry_retention_days.get(), 120);
    assert_eq!(sizing.mode_for_pool("canary"), SizingMode::Enforce);
    assert_eq!(
        sizing.pools["canary"].enforce,
        [
            SizingDimension::Memory,
            SizingDimension::Disk,
            SizingDimension::Jobs,
        ],
    );
    assert_eq!(sizing.mode_for_pool("observation"), SizingMode::Shadow);
    assert_eq!(sizing.mode_for_pool("unlisted"), SizingMode::Off);
    assert!(sizing.params.is_empty());
}

#[test]
fn dispatcher_sizing_defaults_to_static_grants_and_ninety_days_of_telemetry() {
    let (_file, mut options) = write_config(&format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}"));
    options.env = EnvSource::Vars(vec![dispatcher_signing_key_env()]);
    let sizing = load::<DispatcherConfig>(&options)
        .expect("load dispatcher config with omitted sizing settings")
        .dispatcher
        .sizing;
    assert_eq!(sizing.telemetry_retention_days.get(), 90);
    assert_eq!(sizing.mode_for_pool("canary"), SizingMode::Off);
    assert!(sizing.params.is_empty());
}

#[test]
fn dispatcher_sizing_passes_raw_params_through_and_replaces_them_with_env() {
    let sizing = "
  sizing:
    params:
      FileOnly: true
      Nested: {from_file: 7}
";
    let (_file, mut options) =
        write_config(&format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}{sizing}"));
    options.env = EnvSource::Vars(vec![dispatcher_signing_key_env()]);
    let params = load::<DispatcherConfig>(&options)
        .expect("load raw sizing parameters from YAML")
        .dispatcher
        .sizing
        .params;
    assert_eq!(
        Value::Object(params),
        json!({"FileOnly": true, "Nested": {"from_file": 7}}),
    );

    for (value, expected) in [
        (
            r#"{Nested: {from_env: [1.5, "7", false, null]}}"#,
            json!({"Nested": {"from_env": [1.5, "7", false, null]}}),
        ),
        ("{}", json!({})),
    ] {
        options.env = EnvSource::Vars(vec![
            dispatcher_signing_key_env(),
            ("OBSR__DISPATCHER__SIZING__PARAMS".into(), value.into()),
        ]);
        let params = load::<DispatcherConfig>(&options)
            .expect("replace raw sizing parameters via environment")
            .dispatcher
            .sizing
            .params;
        assert_eq!(Value::Object(params), expected);
    }
}

#[test]
fn dispatcher_sizing_params_require_a_whole_mapping() {
    let yaml = format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}");
    let (_file, mut options) = write_config(&yaml);
    options.secret_files = SecretFiles::PathOnly;
    for invalid in ["null", "true", "42", "'text'", "[1, 2]"] {
        assert_failure(
            check_yaml(
                Component::Dispatcher,
                &format!("{yaml}  sizing:\n    params: {invalid}\n"),
            ),
            "dispatcher.sizing.params",
        );
        options.env = EnvSource::Vars(vec![(
            "OBSR__DISPATCHER__SIZING__PARAMS".into(),
            invalid.into(),
        )]);
        assert_failure(
            check(Component::Dispatcher, &options),
            "dispatcher.sizing.params",
        );
    }

    options.env = EnvSource::Vars(vec![(
        "OBSR__DISPATCHER__SIZING__PARAMS__PARAMETER".into(),
        "1".into(),
    )]);
    assert_failure(
        check(Component::Dispatcher, &options),
        "dispatcher.sizing.params.parameter",
    );
}

#[test]
fn dispatcher_sizing_rejects_invalid_retention_and_rollout_settings() {
    for (sizing, path) in [
        ("{telemetry_retention_days: 0}", "telemetry_retention_days"),
        (
            "{telemetry_retention_days: 2147483648}",
            "telemetry_retention_days",
        ),
        ("{typo: true}", "dispatcher.sizing"),
        (
            "{pools: {local: {mode: enforce, typo: true}}}",
            "pools.local",
        ),
        ("{pools: {local: {mode: enforcing}}}", "pools.local.mode"),
        (
            "{pools: {local: {mode: enforce, enforce: [cpu]}}}",
            "pools.local.enforce",
        ),
        (
            "{pools: {local: {mode: enforce, enforce: [memory, memory]}}}",
            "pools.local.enforce[1]",
        ),
    ] {
        let yaml = format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}  sizing: {sizing}\n");
        assert_failure(check_yaml(Component::Dispatcher, &yaml), path);
    }

    let duplicate = "{pools: {local: {mode: off}, local: {mode: enforce}}}";
    let yaml = format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}  sizing: {duplicate}\n");
    assert_failure(
        check_yaml(Component::Dispatcher, &yaml),
        "duplicate YAML mapping key",
    );
}

#[test]
fn dispatcher_rejects_invalid_secure_sandboxes_at_the_offending_path() {
    let label = "must be a lowercase DNS label";
    for (value, suffix, reason) in [
        ("~", "", "expected a sequence"),
        ("null", "", "expected a sequence"),
        ("kvm", "", "expected a sequence"),
        ("[1]", "[0]", "expected a string"),
        ("[true]", "[0]", "expected a string"),
        ("[{a: b}]", "[0]", "expected a string"),
        ("['']", "[0]", label),
        ("['  ']", "[0]", label),
        ("[' kvm']", "[0]", label),
        ("[KVM]", "[0]", label),
        ("[kvm, kvm]", "[1]", "must be unique"),
    ] {
        let yaml = format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}  secure_sandboxes: {value}\n");
        let error = check_yaml(Component::Dispatcher, &yaml).expect_err("invalid sandbox list");
        let issue = &error.issues()[0];
        assert_eq!(
            issue.path(),
            format!("dispatcher.secure_sandboxes{suffix}"),
            "{value}"
        );
        assert!(issue.reason().contains(reason), "{value}: {error}");
    }
}

#[test]
fn dispatcher_loads_tls_and_derives_the_heartbeat_interval_from_the_configured_ttl() {
    let tls = "  heartbeat_ttl: 3s 3ms
  tls:
    cert_file: /etc/obsr/tls/server.crt
    key_file: /etc/obsr/tls/server.key
    client_ca_file: /etc/obsr/tls/client-ca.crt
";
    let (_file, mut options) = write_config(&format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}{tls}"));
    options.env = EnvSource::Vars(vec![dispatcher_signing_key_env()]);
    let settings = load::<DispatcherConfig>(&options)
        .expect("load the dispatcher with TLS")
        .dispatcher;
    assert_eq!(settings.heartbeat_interval(), Duration::from_millis(1001));
    let tls = settings.tls.expect("configured TLS");
    assert_eq!(
        tls.cert_file.as_path(),
        Path::new("/etc/obsr/tls/server.crt")
    );
    assert_eq!(
        tls.key_file.as_path(),
        Path::new("/etc/obsr/tls/server.key")
    );
    assert_eq!(
        tls.client_ca_file.as_deref(),
        Some(Path::new("/etc/obsr/tls/client-ca.crt"))
    );
}

#[test]
fn dispatcher_requires_its_signing_kid_in_a_valid_verification_key_set() {
    let signing_kid_path = "dispatcher.capability.signing_kid";
    for (dispatcher, path, reason) in [
        (
            DISPATCHER.replacen("signing_kid: dispatcher-current", "signing_kid: missing", 1),
            signing_kid_path,
            "must appear in verification_keys",
        ),
        (
            DISPATCHER.replacen(
                "signing_kid: dispatcher-current",
                "signing_kid: invalid.kid",
                1,
            ),
            signing_kid_path,
            "must match [A-Za-z0-9_-]{1,64}",
        ),
        (
            format!(
                "{DISPATCHER}      - kid: dispatcher-current\n        public_key_file: /etc/obsr/capability/second.pub.pem\n"
            ),
            "dispatcher.capability.verification_keys[1].kid",
            "must be unique",
        ),
        (
            DISPATCHER.replace("/etc/obsr/capability/current.pub.pem", "''"),
            "dispatcher.capability.verification_keys[0].public_key_file",
            "must not be empty",
        ),
    ] {
        let yaml = format!("{DATABASE}{REDIS}{OIDC}{dispatcher}");
        let error = check_yaml(Component::Dispatcher, &yaml)
            .expect_err("invalid dispatcher capability must be rejected");
        assert!(
            error
                .issues()
                .iter()
                .any(|issue| issue.path() == path && issue.reason() == reason),
            "expected {path}: {reason}, got: {error}"
        );
    }
}

#[test]
fn dispatcher_rejects_incomplete_tls_and_empty_tls_paths() {
    let prefix = format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}  tls:\n");
    let cert_only = format!("{prefix}    cert_file: /etc/obsr/tls/server.crt\n");
    let error = check_yaml(Component::Dispatcher, &cert_only)
        .expect_err("a TLS certificate requires a matching private key");
    assert_eq!(error.issues()[0].path(), "dispatcher.tls");

    for (cert, key, ca, field) in [
        ("''", "/tls/server.key", "/tls/client-ca.crt", "cert_file"),
        ("/tls/server.crt", "''", "/tls/client-ca.crt", "key_file"),
        ("/tls/server.crt", "/tls/server.key", "''", "client_ca_file"),
    ] {
        let yaml = format!(
            "{prefix}    cert_file: {cert}\n    key_file: {key}\n    client_ca_file: {ca}\n"
        );
        let error =
            check_yaml(Component::Dispatcher, &yaml).expect_err("TLS file paths must be nonempty");
        assert_eq!(error.issues()[0].path(), format!("dispatcher.tls.{field}"));
    }
}

#[test]
fn dispatcher_enforces_inclusive_lease_and_heartbeat_bounds() {
    let prefix = format!("{DATABASE}{REDIS}{OIDC}{DISPATCHER}");
    for input in ["90s", "23h"] {
        check_yaml(
            Component::Dispatcher,
            &format!("{prefix}  lease_duration: {input}\n"),
        )
        .unwrap_or_else(|err| panic!("lease {input} is at an inclusive bound: {err}"));
    }
    check_yaml(
        Component::Dispatcher,
        &format!("{prefix}  heartbeat_ttl: 3s\n"),
    )
    .expect("the minimum heartbeat TTL is allowed");

    for (field, input, path) in [
        ("lease_duration", "89s", "dispatcher.lease_duration"),
        ("lease_duration", "23h 1s", "dispatcher.lease_duration"),
        ("heartbeat_ttl", "2s", "dispatcher.heartbeat_ttl"),
        (
            "heartbeat_ttl",
            "18446744073709551615s",
            "dispatcher.lease_duration",
        ),
    ] {
        let yaml = format!("{prefix}  {field}: {input}\n");
        let error = check_yaml(Component::Dispatcher, &yaml).expect_err("duration is out of range");
        assert_eq!(error.issues()[0].path(), path, "{field}: {input}");
    }
}

#[test]
fn api_identity_cache_ttl_has_inclusive_bounds() {
    for input in ["999ms", "61m"] {
        let yaml = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}  identity_cache_ttl: {input}\n");
        assert_failure(check_yaml(Component::Api, &yaml), "oidc.identity_cache_ttl");
    }
    for (input, seconds) in [("1s", 1), ("1h", 3_600)] {
        let yaml = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}  identity_cache_ttl: {input}\n");
        let (_file, options) = write_config(&yaml);
        let config = load::<ApiConfig>(&options).expect("load a TTL at the inclusive bound");
        assert_eq!(
            config.oidc.identity_cache_ttl.as_std(),
            Duration::from_secs(seconds),
            "{input}"
        );
    }
}

#[test]
fn web_session_defaults_apply_to_missing_blocks_and_fields_without_a_default_key() {
    for (session, idle_seconds) in [("", 8 * 3600), ("    session: {idle_timeout: 2h}\n", 7200)] {
        let (_file, mut options) = write_config(&format!(
            "{DATABASE}{REDIS}{SINGLE}{OIDC}{WEB_CLIENT}    scopes: [openid]\n{session}"
        ));
        options.env = EnvSource::Vars(vec![(
            "OBSR__OIDC__WEB_CLIENT__CLIENT_SECRET".into(),
            "test-secret".into(),
        )]);
        let config = load::<ApiConfig>(&options).expect("load Web UI client with session defaults");
        let web_client = config.oidc.web_client.expect("configured Web UI client");
        assert!(web_client.session_keys.is_none());
        assert_eq!(
            [
                web_client.session.idle_timeout,
                web_client.session.max_lifetime,
                web_client.session.login_timeout,
            ]
            .map(|duration| duration.as_std()),
            [idle_seconds, 24 * 3600, 10 * 60].map(Duration::from_secs),
            "{session:?}"
        );
    }
}

#[test]
fn web_session_time_limits_are_inclusive_and_allow_equal_lifetimes() {
    let base = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}{WEB_CLIENT}    scopes: [openid]\n");
    for session in [
        "idle_timeout: 5m, max_lifetime: 1h, login_timeout: 1m",
        "idle_timeout: 7d, max_lifetime: 30d, login_timeout: 1h",
        "idle_timeout: 7d, max_lifetime: 7d",
    ] {
        let yaml = format!("{base}    session: {{{session}}}\n");
        check_yaml(Component::Api, &yaml)
            .unwrap_or_else(|error| panic!("rejects valid session {session}: {error}"));
    }
}

#[test]
fn web_session_rejects_out_of_range_time_limits_and_short_max_lifetime() {
    let base = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}{WEB_CLIENT}    scopes: [openid]\n");
    for (field, before, after, companion, reason) in [
        (
            "idle_timeout",
            "4m",
            "8d",
            ", max_lifetime: 30d",
            "must be between 5m and 7d",
        ),
        (
            "max_lifetime",
            "59m",
            "31d",
            ", idle_timeout: 5m",
            "must be between 1h and 30d",
        ),
        (
            "login_timeout",
            "59s",
            "61m",
            "",
            "must be between 1m and 1h",
        ),
    ] {
        for value in [before, after] {
            let yaml = format!("{base}    session: {{{field}: {value}{companion}}}\n");
            let error = check_yaml(Component::Api, &yaml)
                .expect_err("out-of-range session duration must be rejected");
            let [issue] = error.issues() else {
                panic!("expected one issue for {field}: {value}, got: {error}");
            };
            assert_eq!(issue.path(), format!("oidc.web_client.session.{field}"));
            assert_eq!(issue.reason(), reason);
        }
    }

    let yaml = format!("{base}    session: {{idle_timeout: 2h, max_lifetime: 1h}}\n");
    let error = check_yaml(Component::Api, &yaml).expect_err("max lifetime is below idle timeout");
    let [issue] = error.issues() else {
        panic!("expected one issue for reversed lifetimes, got: {error}");
    };
    assert_eq!(issue.path(), "oidc.web_client.session.max_lifetime");
    assert_eq!(issue.reason(), "must not be shorter than idle_timeout");
}

#[test]
fn web_session_rejects_unknown_nested_fields() {
    let yaml = format!(
        "{DATABASE}{REDIS}{SINGLE}{OIDC}{WEB_CLIENT}    scopes: [openid]\n    session: {{unknown: 1h}}\n"
    );
    let error = assert_failure(
        check_yaml(Component::Api, &yaml),
        "oidc.web_client.session.unknown",
    );
    assert_eq!(error.issues()[0].reason(), "unknown field");
}

#[test]
fn web_client_requires_the_case_sensitive_openid_scope() {
    let base = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}{WEB_CLIENT}");
    for scopes in ["[profile]", "[OpenID]"] {
        let yaml = format!("{base}    scopes: {scopes}\n");
        let error = check_yaml(Component::Api, &yaml).expect_err("missing openid scope");
        assert_eq!(error.issues()[0].path(), "oidc.web_client.scopes");
        assert_eq!(error.issues()[0].reason(), "must include openid");
    }
    check_yaml(Component::Api, &format!("{base}    scopes: [openid]\n"))
        .expect("openid is sufficient");
}

#[test]
fn web_client_cannot_also_be_mapped_to_an_obsr_login() {
    for client in ["test-web-client", "unrelated-ci"] {
        let yaml = format!(
            "{DATABASE}{REDIS}{SINGLE}{OIDC}  client_logins: {{{client}: ci}}\n\
             {WEB_CLIENT}    scopes: [openid]\n"
        );
        let result = check_yaml(Component::Api, &yaml);
        if client == "test-web-client" {
            let error = result.expect_err("Web UI client ID must not map to a service login");
            assert_eq!(error.issues()[0].path(), "oidc.web_client.client_id");
            assert_eq!(
                error.issues()[0].reason(),
                "must not be a key of oidc.client_logins"
            );
            assert!(!error.to_string().contains(client), "{error}");
            assert!(!format!("{error:?}").contains(client), "{error:?}");
        } else {
            result.expect("a different client may map to an OBSR login");
        }
    }
}

#[test]
fn both_oidc_roles_accept_a_ca_path_and_default_the_introspection_cache_ttl() {
    let dir = tempdir().expect("temporary directory for the unmounted CA path");
    let ca_file = dir.path().join("idp-ca.pem");
    let oidc = format!("{OIDC}  ca_file: '{}'\n{INTROSPECTION}", ca_file.display());
    let secret = (
        "OBSR__OIDC__INTROSPECTION__CLIENT_SECRET".into(),
        "test-secret".into(),
    );

    let (_api_file, mut api_options) = write_config(&format!("{DATABASE}{REDIS}{SINGLE}{oidc}"));
    api_options.env = EnvSource::Vars(vec![secret.clone()]);
    let api = load::<ApiConfig>(&api_options).expect("load API with introspection configured");
    assert_eq!(api.oidc.ca_file.as_deref(), Some(ca_file.as_path()));
    let introspection = api.oidc.introspection.expect("configured introspection");
    assert_eq!(introspection.cache_ttl.as_std(), Duration::from_secs(60));

    let (_dispatcher_file, mut dispatcher_options) =
        write_config(&format!("{DATABASE}{REDIS}{oidc}{DISPATCHER}"));
    dispatcher_options.env = EnvSource::Vars(vec![secret, dispatcher_signing_key_env()]);
    let dispatcher = load::<DispatcherConfig>(&dispatcher_options)
        .expect("load dispatcher with introspection configured");
    assert_eq!(dispatcher.oidc.ca_file.as_deref(), Some(ca_file.as_path()));
    let introspection = dispatcher
        .oidc
        .introspection
        .expect("configured introspection");
    assert_eq!(introspection.cache_ttl.as_std(), Duration::from_secs(60));
}

#[test]
fn both_oidc_roles_reject_out_of_range_introspection_ttls_and_empty_ca_paths() {
    for (component, public, settings) in [
        (Component::Api, SINGLE, ""),
        (Component::Dispatcher, "", DISPATCHER),
    ] {
        for input in ["0s", "2h"] {
            let yaml = format!(
                "{DATABASE}{REDIS}{public}{OIDC}{INTROSPECTION}    client_secret_file: /run/secrets/oidc-introspection\n    cache_ttl: {input}\n{settings}"
            );
            assert_failure(check_yaml(component, &yaml), "oidc.introspection.cache_ttl");
        }

        let yaml = format!("{DATABASE}{REDIS}{public}{OIDC}  ca_file: ''\n{settings}");
        assert_failure(check_yaml(component, &yaml), "oidc.ca_file");
    }
}

#[test]
fn embedded_credentials_are_rejected_without_echoing_them() {
    let prefix = format!("{DATABASE}{REDIS}{SINGLE}{OIDC}");
    for (original, replacement, path) in [
        (
            "postgresql://obsr@",
            "postgresql://obsr:must-not-echo@",
            "database.url",
        ),
        (
            "postgres.example.test/obsr",
            "postgres.example.test/obsr?p%61sswOrd=must-not-echo",
            "database.url",
        ),
        (
            "rediss://valkey",
            "rediss://obsr:must-not-echo@valkey",
            "redis.url",
        ),
        (
            "valkey.example.test/0",
            "valkey.example.test/0?password=must-not-echo",
            "redis.url",
        ),
        (
            "https://idp",
            "https://client:must-not-echo@idp",
            "oidc.issuer",
        ),
        (
            "realms/obsr",
            "realms/obsr?access_token=must-not-echo",
            "oidc.issuer",
        ),
        (
            "https://api",
            "https://client:must-not-echo@api",
            "public.api_url",
        ),
    ] {
        let invalid = prefix.replace(original, replacement);
        let error = assert_failure(check_yaml(Component::Api, &invalid), path);
        assert!(
            !error.to_string().contains("must-not-echo"),
            "credential leaked: {error}"
        );
        assert!(!format!("{error:?}").contains("must-not-echo"));
    }
}

#[test]
fn redis_accepts_tcp_schemes_and_single_database_indexes() {
    for url in [
        "redis://valkey.example.test",
        "rediss://valkey.example.test:6379/",
        "valkey://[::1]:6379/001",
        "valkeys://valkey.example.test/9223372036854775807",
    ] {
        let yaml = format!("{DATABASE}redis:\n  url: '{url}'\n{SINGLE}{OIDC}");
        check_yaml(Component::Api, &yaml)
            .unwrap_or_else(|error| panic!("expected to accept {url}: {error}"));
    }
}

#[test]
fn redis_rejects_invalid_urls_without_echoing_input() {
    for url in [
        "REDISS://valkey.example.test",
        "redis+unix:///valkey.sock",
        "redis:///0",
        "redis://valkey.example.test:must-not-echo",
        "redis://must-not-echo@valkey.example.test",
        "redis://@valkey.example.test",
        "redis://:@valkey.example.test",
        "redis://valkey.example.test?protocol=must-not-echo",
        "redis://valkey.example.test?",
        "rediss://valkey.example.test#insecure",
        "rediss://valkey.example.test#must-not-echo",
        "rediss://valkey.example.test#",
        "valkey://valkey.example.test/must-not-echo",
        "valkey://valkey.example.test/1/2",
        "valkey://valkey.example.test//1",
        "valkey://valkey.example.test/1/",
        "valkey://valkey.example.test/must-not-echo/../1",
        "valkey://valkey.example.test/-1",
        "valkey://valkey.example.test/+1",
        "valkey://valkey.example.test/9223372036854775808",
    ] {
        let yaml = format!("{DATABASE}redis:\n  url: '{url}'\n{SINGLE}{OIDC}");
        let error = assert_failure(check_yaml(Component::Api, &yaml), "redis.url");
        assert!(!error.to_string().contains("must-not-echo"), "{error}");
        assert!(!format!("{error:?}").contains("must-not-echo"));
    }
}

#[test]
fn redis_named_acl_user_must_be_nonempty_and_have_a_password() {
    let password = "  password_file: /run/secrets/obsr/redis-password\n";
    for settings in [password.to_owned(), format!("{password}  username: obsr\n")] {
        let yaml = format!("{DATABASE}{REDIS}{settings}{SINGLE}{OIDC}");
        check_yaml(Component::Api, &yaml).expect("password works with or without an ACL username");
    }

    for settings in [
        "  username: must-not-echo\n".to_owned(),
        format!("{password}  username: ''\n"),
    ] {
        let yaml = format!("{DATABASE}{REDIS}{settings}{SINGLE}{OIDC}");
        let error = assert_failure(check_yaml(Component::Api, &yaml), "redis.username");
        assert!(!error.to_string().contains("must-not-echo"), "{error}");
    }
}

#[test]
fn redis_ca_path_requires_a_tls_scheme() {
    for scheme in ["redis", "valkey", "rediss", "valkeys"] {
        let yaml = format!(
            "{DATABASE}redis:\n  url: {scheme}://valkey.example.test\n  \
             tls_ca_cert_file: /example/redis-ca.crt\n{SINGLE}{OIDC}"
        );
        let result = check_yaml(Component::Api, &yaml);
        if matches!(scheme, "rediss" | "valkeys") {
            result.expect("TLS URLs accept a CA bundle");
        } else {
            assert_failure(result, "redis.tls_ca_cert_file");
        }
    }
    let yaml = format!("{DATABASE}{REDIS}  tls_ca_cert_file: ''\n{SINGLE}{OIDC}");
    assert_failure(check_yaml(Component::Api, &yaml), "redis.tls_ca_cert_file");
}

#[test]
fn database_defaults_require_verified_tls_and_bound_the_pool() {
    let (_file, options) = write_config("database: {url: 'postgres://localhost/obsr'}");
    let config = load::<AdminConfig>(&options).expect("load minimal database config");
    assert_eq!(config.database.ssl_mode, DatabaseSslMode::VerifyFull);
    assert!(config.database.ssl_root_cert_file.is_none());
    assert_eq!(config.database.max_connections.get(), 10);
    assert_eq!(config.database.min_connections, 0);
    assert_eq!(
        config.database.acquire_timeout.as_std(),
        Duration::from_secs(5)
    );
}

#[test]
fn database_rejects_non_postgres_urls_and_tls_query_options() {
    let unsupported = DATABASE.replace("postgresql://", "https://");
    assert_failure(check_yaml(Component::Admin, &unsupported), "database.url");

    for parameter in [
        "sslmode",
        "ssl-mode",
        "sslrootcert",
        "ssl-root-cert",
        "ssl-ca",
        "sslcert",
        "ssl-cert",
        "sslkey",
        "ssl-key",
        "sslnegotiation",
        "ssl-negotiation",
        "SSL%4dODE",
    ] {
        let invalid = DATABASE.replace("/obsr\n", &format!("/obsr?{parameter}=must-not-echo\n"));
        let error = assert_failure(check_yaml(Component::Admin, &invalid), "database.url");
        let message = error.to_string();
        assert!(message.contains("ssl_mode") && message.contains("ssl_root_cert_file"));
        assert!(!message.contains("must-not-echo"));
    }
}

#[test]
fn database_ca_path_requires_a_verifying_mode() {
    for mode in ["disable", "require", "verify-ca", "verify-full"] {
        let yaml = format!("{DATABASE}  ssl_mode: {mode}\n  ssl_root_cert_file: /example/ca.crt\n");
        let result = check_yaml(Component::Admin, &yaml);
        if mode.starts_with("verify-") {
            result.expect("verifying modes accept a CA bundle");
        } else {
            assert_failure(result, "database.ssl_root_cert_file");
        }
    }
    let empty_path = format!("{DATABASE}  ssl_root_cert_file: ''\n");
    assert_failure(
        check_yaml(Component::Admin, &empty_path),
        "database.ssl_root_cert_file",
    );
    for mode in ["allow", "prefer"] {
        let yaml = format!("{DATABASE}  ssl_mode: {mode}\n");
        assert_failure(check_yaml(Component::Admin, &yaml), "database.ssl_mode");
    }
}

#[test]
fn pool_minimum_cannot_exceed_the_maximum() {
    let valid = DATABASE.replace("min_connections: 1", "min_connections: 8");
    check_yaml(Component::Admin, &valid).expect("a fixed-size pool is allowed");
    let invalid = DATABASE.replace("min_connections: 1", "min_connections: 9");
    assert_failure(
        check_yaml(Component::Admin, &invalid),
        "database.min_connections",
    );
    let zero = DATABASE.replace("max_connections: 8", "max_connections: 0");
    assert_failure(
        check_yaml(Component::Admin, &zero),
        "database.max_connections",
    );
}

#[test]
fn durations_accept_yaml_and_typed_environment_overrides() {
    let (_file, mut options) = write_config(&DATABASE.replace("5s", "'24h'"));
    let config = load::<AdminConfig>(&options).expect("load a YAML duration");
    assert_eq!(
        config.database.acquire_timeout.as_std(),
        Duration::from_secs(86_400)
    );

    for (input, expected) in [
        ("30s", Duration::from_secs(30)),
        ("1h30min 4.2s 3µs", Duration::new(5_404, 200_003_000)),
        ("1w 2d 1m", Duration::from_secs(777_660)),
        ("1m", Duration::from_secs(60)),
        ("0", Duration::ZERO),
        ("18446744073709551615s 999999999ns", Duration::MAX),
    ] {
        options.env = EnvSource::Vars(vec![(
            "OBSR__DATABASE__ACQUIRE_TIMEOUT".into(),
            input.into(),
        )]);
        let config = load::<AdminConfig>(&options).expect("load a valid duration override");
        assert_eq!(
            config.database.acquire_timeout.as_std(),
            expected,
            "{input}"
        );
    }
}

#[test]
fn invalid_durations_report_the_field_without_echoing_input() {
    let (_file, mut options) = write_config(DATABASE);
    for input in [
        "",
        "30",
        "-1s",
        "1.s",
        "0.1ns",
        "1fortnight",
        "1M",
        "1month",
        "2months",
        "1y",
        "1yr",
        "1yrs",
        "1year",
        "2years",
        "1ms must-not-echo",
        "18446744073709551616s",
        "18446744073709551615s 1s",
    ] {
        options.env = EnvSource::Vars(vec![(
            "OBSR__DATABASE__ACQUIRE_TIMEOUT".into(),
            input.into(),
        )]);
        let error = assert_failure(
            check(Component::Admin, &options),
            "database.acquire_timeout",
        );
        assert!(
            error
                .to_string()
                .contains("OBSR__DATABASE__ACQUIRE_TIMEOUT"),
            "{error}"
        );
        assert!(!error.to_string().contains("must-not-echo"), "{error}");
    }
}

#[test]
fn both_storage_roles_enforce_the_gc_grace_threshold() {
    let (_file, options) = write_config(&format!("{DATABASE}{STORAGE}"));
    let config =
        load::<SrcstoreConfig>(&options).expect("storage should default to a safe grace period");
    assert_eq!(
        config.storage.gc_grace.as_std(),
        Duration::from_secs(24 * 60 * 60)
    );

    for (component, extra) in [
        (Component::Srcstore, ""),
        (
            Component::Repostore,
            "signer_endpoint: https://signer.example.test\n",
        ),
    ] {
        check_yaml(
            component,
            &format!("{DATABASE}{STORAGE}  gc_grace: 24h\n{extra}"),
        )
        .expect("an explicit 24h grace period is allowed");
        assert_failure(
            check_yaml(
                component,
                &format!("{DATABASE}{STORAGE}  gc_grace: 23h 59m 59s\n{extra}"),
            ),
            "storage.gc_grace",
        );
    }
}

#[test]
fn publisher_max_concurrency_must_be_positive() {
    let yaml = format!("{DATABASE}{PUBLISHER}");
    let one = yaml.replace("max_concurrency: 4", "max_concurrency: 1");
    check_yaml(Component::Publisher, &one).expect("one publication at a time is valid");

    let zero = yaml.replace("max_concurrency: 4", "max_concurrency: 0");
    let (_file, mut options) = write_config(&yaml);
    options.env = EnvSource::Vars(vec![(
        "OBSR__PUBLISHER__MAX_CONCURRENCY".into(),
        "0".into(),
    )]);
    for result in [
        check_yaml(Component::Publisher, &zero),
        check(Component::Publisher, &options),
    ] {
        let error = result.expect_err("zero concurrency must be rejected");
        assert_eq!(error.issues()[0].path(), "publisher.max_concurrency");
    }
}

#[test]
fn signer_endpoints_cannot_carry_authentication_credentials() {
    let endpoint = "signer_endpoint: https://signer.example.test?token=must-not-echo\n";
    let api = format!("{DATABASE}{REDIS}{SPLIT}{OIDC}signer:\n  endpoint:");
    let cases = [
        (
            Component::Api,
            format!("{api} https://signer.example.test?token=must-not-echo\n"),
            "signer.endpoint",
        ),
        (
            Component::Api,
            format!("{api} https://u:must-not-echo@signer.example.test\n"),
            "signer.endpoint",
        ),
        (
            Component::Repostore,
            format!("{DATABASE}{STORAGE}{endpoint}"),
            "signer_endpoint",
        ),
        (
            Component::Publisher,
            format!("{DATABASE}{PUBLISHER}")
                .replace("signer_endpoint: https://signer.example.test\n", endpoint),
            "publisher.signer_endpoint",
        ),
    ];
    for (component, yaml, path) in cases {
        let error = assert_failure(check_yaml(component, &yaml), path);
        assert!(
            !error.to_string().contains("must-not-echo"),
            "credential leaked: {error}"
        );
    }
}

#[test]
fn key_backend_requires_a_known_tag_and_a_secret_reference() {
    let signer = "\
signer:
  listen: 0.0.0.0:9102
  max_concurrency: 4
  key_cache_ttl: 10m
  service_auth:
    allowed_service_accounts: [system:serviceaccount:obsr:obsr-repostore]
";
    let config = |backend| format!("{DATABASE}{signer}  key_backend: {backend}\n");
    check_yaml(
        Component::Signer,
        &config("{type: envelope, kek_file: /run/secrets/obsr/signer-kek}"),
    )
    .expect("path-only validation accepts an envelope KEK reference");

    let (_file, mut options) = write_config(&config(
        "{type: envelope, kek_file: /nonexistent/envelope-key}",
    ));
    options.env = EnvSource::Vars(vec![(
        "OBSR__SIGNER__KEY_BACKEND__KEK".to_owned(),
        "test-envelope-key".to_owned(),
    )]);
    let load_error = load::<SignerConfig>(&options).expect_err("direct KEK env override");
    options.secret_files = SecretFiles::PathOnly;
    let check_error =
        check(Component::Signer, &options).expect_err("direct KEK in path-only check");
    for error in [load_error, check_error] {
        let issue = &error.issues()[0];
        assert_eq!(issue.path(), "signer.key_backend.kek");
        assert_eq!(
            issue.reason(),
            "this secret must be read from a file; direct values are not accepted"
        );
        assert!(!error.to_string().contains("test-envelope-key"));
        assert!(!format!("{error:?}").contains("test-envelope-key"));
    }

    for backend in [
        "{kek_file: /run/secrets/obsr/signer-kek}",
        "{type: vault, kek_file: /run/secrets/obsr/signer-kek}",
        "{type: envelope}",
        "{type: envelope, kek_file: /run/secrets/obsr/signer-kek, extra: true}",
        "{type: envelope, kek: must-not-echo}",
    ] {
        let error = assert_failure(
            check_yaml(Component::Signer, &config(backend)),
            "signer.key_backend",
        );
        assert!(
            !error.to_string().contains("must-not-echo"),
            "credential leaked: {error}"
        );
    }
}
