use std::{fs, path::Path, time::Duration};

use obsr_config::{
    Component, ComponentConfig, ConfigError, ConfigSource, EnvSource, FileSource, LoadOptions,
    components::{RepostoreConfig, RepostoreEvidenceConfig, SrcstoreConfig, StorageConfig},
    load, schema,
};
use serde_json::{Value, json};
use tempfile::tempdir;

const COMPONENTS: [Component; 2] = [Component::Srcstore, Component::Repostore];
const CONFIG: &str = "\
database: {url: 'postgres://obsr@localhost/obsr', max_connections: 8, min_connections: 1, acquire_timeout: 5s}
storage:
  listen: '[::]:9100'
  shard: primary-1
  data_dir: /var/lib/obsr/storage
  internal_url: http://storage.obsr.svc:9100
  external_url: https://storage.example.test/shards/primary-1/
  service_auth:
    allowed_service_accounts: [system:serviceaccount:obsr:api]
";
const SIGNER_ENDPOINT: &str = "signer_endpoint: https://signer.example.test\n";
const CA_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const TOKEN_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const PLANNER_AUTH: &str = "  planner_auth:
    audience: obsr.planner.service.v1
    allowed_service_accounts: [system:serviceaccount:obsr:obsr-planner]
";

fn sign_for(component: Component) -> &'static str {
    match component {
        Component::Srcstore => "",
        Component::Repostore => SIGNER_ENDPOINT,
        _ => unreachable!("not a storage component: {component}"),
    }
}

fn load_storage(
    component: Component,
    yaml: &str,
    vars: &[(&str, &str)],
) -> Result<StorageConfig, ConfigError> {
    match component {
        Component::Srcstore => {
            load_storage_config::<SrcstoreConfig>(yaml, vars).map(|config| config.storage)
        }
        Component::Repostore => {
            load_storage_config::<RepostoreConfig>(yaml, vars).map(|config| config.storage)
        }
        _ => unreachable!("not a storage component: {component}"),
    }
}

fn load_storage_config<T: ComponentConfig>(
    yaml: &str,
    vars: &[(&str, &str)],
) -> Result<T, ConfigError> {
    let dir = tempdir().expect("temporary config directory");
    let path = dir.path().join("storage.yaml");
    fs::write(&path, format!("{yaml}{}", sign_for(T::COMPONENT))).expect("write storage config");
    load::<T>(&LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::Vars(
            vars.iter()
                .map(|&(key, value)| (key.into(), value.into()))
                .collect(),
        ),
        ..LoadOptions::default()
    })
}

fn assert_invalid(component: Component, yaml: &str, path: &str) -> ConfigError {
    let error = load_storage(component, yaml, &[])
        .expect_err("invalid storage configuration should be rejected");
    assert_eq!(
        error.issues()[0].path(),
        path,
        "{component}: {error}\n{yaml}"
    );
    error
}

#[test]
fn both_storage_roles_load_defaults_and_base_urls() {
    for component in COMPONENTS {
        let storage = load_storage(component, CONFIG, &[]).expect("minimal storage config");
        assert_eq!(storage.shard, "primary-1");
        assert_eq!(
            storage.internal_url.as_str(),
            "http://storage.obsr.svc:9100/"
        );
        assert_eq!(
            storage.external_url.as_str(),
            "https://storage.example.test/shards/primary-1/"
        );
        assert!(!storage.default_shard);
        assert_eq!(storage.gc_grace.as_std(), Duration::from_secs(24 * 60 * 60));
        assert_eq!(storage.max_object_bytes.get(), 64 * (1 << 30));
        assert_eq!(storage.reserve_free_bytes, 1 << 30);
        assert!(storage.capability_keys.is_empty());
        assert!(storage.planner_auth.is_none());

        let auth = storage.service_auth;
        assert_eq!(auth.audience, "obsr-storage");
        assert_eq!(
            auth.allowed_service_accounts,
            ["system:serviceaccount:obsr:api"]
        );
        assert_eq!(auth.cache_ttl.as_std(), Duration::from_secs(5 * 60));
        assert_eq!(
            auth.token_review.api_server.as_str(),
            "https://kubernetes.default.svc/"
        );
        assert_eq!(auth.token_review.ca_file.as_path(), Path::new(CA_FILE));
        assert_eq!(
            auth.token_review.token_file.as_path(),
            Path::new(TOKEN_FILE)
        );
    }
}

#[test]
fn srcstore_accepts_dedicated_planner_auth() {
    let yaml = format!("{CONFIG}{PLANNER_AUTH}");
    let storage = load_storage(Component::Srcstore, &yaml, &[]).expect("valid planner auth");
    let planner = storage.planner_auth.expect("configured planner auth");
    assert_eq!(planner.audience, "obsr.planner.service.v1");
    assert_eq!(
        planner.allowed_service_accounts,
        ["system:serviceaccount:obsr:obsr-planner"]
    );
}

#[test]
fn srcstore_rejects_planner_audience_collisions() {
    // Keep the default storage audience distinct from the configured one so
    // that each collision is exercised independently.
    for audience in ["obsr-storage", "custom-storage", "obsr.source.service.v1"] {
        let planner_auth = PLANNER_AUTH.replace("obsr.planner.service.v1", audience);
        let yaml = format!("{CONFIG}    audience: custom-storage\n{planner_auth}");
        assert_invalid(Component::Srcstore, &yaml, "storage.planner_auth.audience");
    }
}

#[test]
fn srcstore_rejects_planner_accounts_shared_with_storage() {
    let planner_auth = PLANNER_AUTH.replace(":obsr-planner", ":api");
    let yaml = format!("{CONFIG}{planner_auth}");
    assert_invalid(
        Component::Srcstore,
        &yaml,
        "storage.planner_auth.allowed_service_accounts",
    );
}

#[test]
fn srcstore_validates_planner_token_review_settings() {
    let yaml = format!(
        "{CONFIG}{PLANNER_AUTH}    token_review:\n      api_server: http://kubernetes.default.svc/\n"
    );
    assert_invalid(
        Component::Srcstore,
        &yaml,
        "storage.planner_auth.token_review.api_server",
    );
}

#[test]
fn repostore_rejects_planner_auth() {
    let yaml = format!("{CONFIG}{PLANNER_AUTH}");
    assert_invalid(Component::Repostore, &yaml, "storage.planner_auth");
}

#[test]
fn repostore_plan_cache_requires_a_dedicated_https_origin() {
    for endpoint in [
        "http://cache.example.test/",
        "https://cache.example.test/plans/",
        "https://cache.example.test/?scope=plan",
        "https://service@cache.example.test/",
    ] {
        let yaml = format!("{CONFIG}plan_cache: {{endpoint: '{endpoint}'}}\n");
        assert_invalid(Component::Repostore, &yaml, "plan_cache.endpoint");
    }
    let yaml = format!(
        "{CONFIG}plan_cache: {{endpoint: 'https://cache.example.test/', ca_file: certs/ca.pem}}\n"
    );
    assert_invalid(Component::Repostore, &yaml, "plan_cache.ca_file");
}

#[test]
fn repostore_evidence_is_opt_in_and_accepts_file_and_environment_settings() {
    let config = load_storage_config::<RepostoreConfig>(CONFIG, &[])
        .expect("load repostore without evidence");
    assert!(config.evidence.is_none());

    let yaml =
        format!("{CONFIG}evidence: {{root: /var/lib/obsr/storage-evidence, max_bytes: 64}}\n");
    let config = load_storage_config::<RepostoreConfig>(&yaml, &[])
        .expect("load evidence separate from the storage directory");
    let evidence: RepostoreEvidenceConfig = config.evidence.expect("configured evidence");
    assert_eq!(evidence.root, Path::new("/var/lib/obsr/storage-evidence"));
    assert_eq!(evidence.max_bytes.get(), 64);

    let config = load_storage_config::<RepostoreConfig>(
        CONFIG,
        &[
            ("OBSR__EVIDENCE__ROOT", "/archive/run"),
            ("OBSR__EVIDENCE__MAX_BYTES", "128"),
        ],
    )
    .expect("configure evidence through the environment");
    let evidence = config.evidence.expect("configured evidence");
    assert_eq!(evidence.root, Path::new("/archive/run"));
    assert_eq!(evidence.max_bytes.get(), 128);
}

#[test]
fn repostore_evidence_requires_a_clean_absolute_root_and_positive_quota() {
    for (fields, invalid_field) in [
        ("max_bytes: 64", "root"),
        ("root: /archive/run", "max_bytes"),
        ("root: /archive/run, max_bytes: 0", "max_bytes"),
        ("root: /archive/run, max_bytes: -1", "max_bytes"),
        ("root: /archive/run, max_bytes: 1.5", "max_bytes"),
        ("root: /archive/run, max_bytes: 64, extra: true", "extra"),
        ("root: '', max_bytes: 64", "root"),
        ("root: archive/run, max_bytes: 64", "root"),
        ("root: /, max_bytes: 64", "root"),
        ("root: /archive/../run, max_bytes: 64", "root"),
        ("root: /archive/./run, max_bytes: 64", "root"),
        ("root: /archive/run/., max_bytes: 64", "root"),
    ] {
        let yaml = format!("{CONFIG}evidence: {{{fields}}}\n");
        assert_invalid(
            Component::Repostore,
            &yaml,
            &format!("evidence.{invalid_field}"),
        );
    }
}

#[test]
fn repostore_evidence_rejects_lexical_overlap_with_storage() {
    for root in [
        "/var/lib/obsr/storage",
        "/var/lib/obsr/storage/archive",
        "/var/lib/obsr",
    ] {
        let yaml = format!("{CONFIG}evidence: {{root: {root}, max_bytes: 64}}\n");
        assert_invalid(Component::Repostore, &yaml, "evidence.root");
    }
}

#[test]
fn shard_requires_a_yaml_string_containing_a_dns_label() {
    let longest = "a".repeat(63);
    let too_long = "a".repeat(64);
    for component in COMPONENTS {
        for (yaml_input, expected) in [("a", "a"), ("'0'", "0"), (&longest, longest.as_str())] {
            let yaml = CONFIG.replace("shard: primary-1", &format!("shard: {yaml_input}"));
            let storage = load_storage(component, &yaml, &[])
                .unwrap_or_else(|err| panic!("{component} shard {yaml_input}: {err}"));
            assert_eq!(storage.shard, expected);
        }
        for input in [
            "0",
            "''",
            "Upper",
            "-edge",
            "edge-",
            "with.dot",
            "with_underscore",
            "'with space'",
            &too_long,
        ] {
            let yaml = CONFIG.replace("shard: primary-1", &format!("shard: {input}"));
            assert_invalid(component, &yaml, "storage.shard");
        }
    }
}

#[test]
fn both_registration_urls_are_required_and_must_be_clean_http_bases() {
    for component in COMPONENTS {
        for (field, original) in [
            ("internal_url", "http://storage.obsr.svc:9100"),
            (
                "external_url",
                "https://storage.example.test/shards/primary-1/",
            ),
        ] {
            let path = format!("storage.{field}");
            let line = format!("  {field}: {original}\n");
            assert_invalid(component, &CONFIG.replace(&line, ""), &path);
            for invalid in [
                "ftp://storage.example.test/",
                "/relative/",
                "https://storage.example.test/shards/primary-1",
                "https://storage.example.test/?page=1",
                "https://storage.example.test/?",
                "https://storage.example.test/#details",
                "https://storage.example.test/#",
                "https://private-user:private-password@storage.example.test/",
            ] {
                let yaml = CONFIG.replace(&line, &format!("  {field}: '{invalid}'\n"));
                let error = assert_invalid(component, &yaml, &path);
                for marker in ["private-user", "private-password"] {
                    assert!(!error.to_string().contains(marker));
                    assert!(!format!("{error:?}").contains(marker));
                }
            }
        }
    }
}

#[test]
fn object_quota_must_be_positive_but_free_space_reserve_can_be_zero() {
    for component in COMPONENTS {
        let yaml = format!("{CONFIG}  max_object_bytes: 1\n  reserve_free_bytes: 0\n");
        let storage = load_storage(component, &yaml, &[]).expect("zero reserve is allowed");
        assert_eq!(storage.max_object_bytes.get(), 1);
        assert_eq!(storage.reserve_free_bytes, 0);
        assert_invalid(
            component,
            &yaml.replace("max_object_bytes: 1", "max_object_bytes: 0"),
            "storage.max_object_bytes",
        );
    }
}

#[test]
fn existing_srcstore_sample_loads_default_layer_limits() {
    let config = load_storage_config::<SrcstoreConfig>(
        include_str!("../samples/srcstore.yaml"),
        &[
            ("OBSR__DATABASE__PASSWORD", "test"),
            ("OBSR__REDIS__PASSWORD", "test"),
        ],
    )
    .expect("load srcstore sample without layer limits");

    assert_eq!(config.layers.max_files.get(), 100_000);
    assert_eq!(config.layers.max_total_bytes.get(), 2 * (1 << 30));
    assert_eq!(config.layers.max_file_bytes.get(), 128 * (1 << 20));
}

#[test]
fn partial_layer_limits_keep_defaults_and_accept_environment_overrides() {
    let yaml = format!("{CONFIG}layers: {{max_files: 50}}\n");
    let config =
        load_storage_config::<SrcstoreConfig>(&yaml, &[]).expect("load partial layer limits");
    assert_eq!(config.layers.max_files.get(), 50);
    assert_eq!(config.layers.max_total_bytes.get(), 2 * (1 << 30));
    assert_eq!(config.layers.max_file_bytes.get(), 128 * (1 << 20));

    let config = load_storage_config::<SrcstoreConfig>(
        &yaml,
        &[
            ("OBSR__LAYERS__MAX_FILES", "75"),
            ("OBSR__LAYERS__MAX_FILE_BYTES", "1048576"),
        ],
    )
    .expect("load environment overrides for layer limits");
    assert_eq!(config.layers.max_files.get(), 75);
    assert_eq!(config.layers.max_total_bytes.get(), 2 * (1 << 30));
    assert_eq!(config.layers.max_file_bytes.get(), 1 << 20);
}

#[test]
fn layer_limits_reject_zero_and_unknown_fields() {
    for (field, value) in [
        ("max_files", 0),
        ("max_total_bytes", 0),
        ("max_file_bytes", 0),
        ("max_unknown", 1),
    ] {
        let yaml = format!("{CONFIG}layers: {{{field}: {value}}}\n");
        assert_invalid(Component::Srcstore, &yaml, &format!("layers.{field}"));
    }
}

#[test]
fn scmsync_package_limit_defaults_and_accepts_file_and_environment_overrides() {
    for yaml in [CONFIG.to_owned(), format!("{CONFIG}scmsync: {{}}\n")] {
        let config =
            load_storage_config::<SrcstoreConfig>(&yaml, &[]).expect("load default scmsync limit");
        assert_eq!(config.scmsync.max_packages.get(), 20_000);
    }

    let yaml = format!("{CONFIG}scmsync: {{max_packages: 50}}\n");
    let config = load_storage_config::<SrcstoreConfig>(&yaml, &[])
        .expect("load scmsync limit from the file");
    assert_eq!(config.scmsync.max_packages.get(), 50);

    let config =
        load_storage_config::<SrcstoreConfig>(&yaml, &[("OBSR__SCMSYNC__MAX_PACKAGES", "75")])
            .expect("load scmsync limit from the environment");
    assert_eq!(config.scmsync.max_packages.get(), 75);
}

#[test]
fn scmsync_package_limit_rejects_zero() {
    let yaml = format!("{CONFIG}scmsync: {{max_packages: 0}}\n");
    assert_invalid(Component::Srcstore, &yaml, "scmsync.max_packages");

    let error =
        load_storage_config::<SrcstoreConfig>(CONFIG, &[("OBSR__SCMSYNC__MAX_PACKAGES", "0")])
            .expect_err("zero environment override should be rejected");
    assert_eq!(error.issues()[0].path(), "scmsync.max_packages");
}

#[test]
fn capability_public_keys_require_valid_unique_ids_and_nonempty_paths() {
    let longest = "K".repeat(64);
    let too_long = "K".repeat(65);
    for component in COMPONENTS {
        let keys_yaml = format!(
            "{CONFIG}  capability_keys:\n    - {{kid: 'A-0_z', public_key_file: /keys/first.pem}}\n"
        );
        let yaml =
            format!("{keys_yaml}    - {{kid: '{longest}', public_key_file: /keys/next.pem}}\n");
        let storage = load_storage(component, &yaml, &[]).expect("valid capability public keys");
        assert_eq!(storage.capability_keys[0].kid, "A-0_z");
        assert_eq!(
            storage.capability_keys[0].public_key_file.as_path(),
            Path::new("/keys/first.pem")
        );
        assert_eq!(storage.capability_keys[1].kid, longest);

        for invalid in [
            "",
            "bad.dot",
            "bad/segment",
            "bad space",
            "nönascii",
            &too_long,
            "A-0_z",
        ] {
            let yaml =
                format!("{keys_yaml}    - {{kid: '{invalid}', public_key_file: /keys/next.pem}}\n");
            assert_invalid(component, &yaml, "storage.capability_keys[1].kid");
        }
        assert_invalid(
            component,
            &format!("{keys_yaml}    - {{kid: B, public_key_file: ''}}\n"),
            "storage.capability_keys[1].public_key_file",
        );
    }
}

#[test]
fn service_auth_requires_a_nonempty_list_of_exact_service_account_subjects() {
    const ALLOWLIST: &str = "[system:serviceaccount:obsr:api]";
    const ALLOWLIST_PATH: &str = "storage.service_auth.allowed_service_accounts";
    const SUBJECT: &str = "system:serviceaccount:obsr-prod:read.only-1";
    for component in COMPONENTS {
        assert_invalid(
            component,
            &CONFIG.replace(
                "  service_auth:\n    allowed_service_accounts: [system:serviceaccount:obsr:api]\n",
                "",
            ),
            "storage.service_auth",
        );
        assert_invalid(
            component,
            &CONFIG.replace(
                "service_auth:\n    allowed_service_accounts: [system:serviceaccount:obsr:api]",
                "service_auth: {}",
            ),
            ALLOWLIST_PATH,
        );
        assert_invalid(component, &CONFIG.replace(ALLOWLIST, "[]"), ALLOWLIST_PATH);
        for invalid in [
            "user:serviceaccount:obsr:api",
            "system:user:obsr:api",
            "system:serviceaccount:obsr",
            "system:serviceaccount:obsr:api:extra",
            "system:serviceaccount::api",
            "system:serviceaccount:obsr:",
            "system:serviceaccount:obsr.prod:api",
            "system:serviceaccount:obsr:Read",
            "system:serviceaccount:obsr:read..only",
            "system:serviceaccount:obsr:read.-only",
            "system:serviceaccount:obsr:read_only",
        ] {
            let yaml = CONFIG.replace(
                ALLOWLIST,
                &format!("[system:serviceaccount:obsr:api, '{invalid}']"),
            );
            assert_invalid(component, &yaml, &format!("{ALLOWLIST_PATH}[1]"));
        }
        let yaml = CONFIG.replace(ALLOWLIST, &format!("['{SUBJECT}', '{SUBJECT}']"));
        let storage = load_storage(component, &yaml, &[]).expect("duplicates are accepted");
        assert_eq!(
            storage.service_auth.allowed_service_accounts,
            [SUBJECT, SUBJECT]
        );
    }
}

#[test]
fn partial_token_review_configuration_keeps_defaults_and_rejects_invalid_values() {
    for component in COMPONENTS {
        let yaml = format!(
            "{CONFIG}    audience: custom-storage\n    token_review:\n      token_file: /custom/token\n"
        );
        let auth = load_storage(component, &yaml, &[])
            .expect("partial TokenReview settings")
            .service_auth;
        assert_eq!(auth.audience, "custom-storage");
        assert_eq!(
            auth.token_review.api_server.as_str(),
            "https://kubernetes.default.svc/"
        );
        assert_eq!(auth.token_review.ca_file.as_path(), Path::new(CA_FILE));
        assert_eq!(
            auth.token_review.token_file.as_path(),
            Path::new("/custom/token")
        );

        for (overrides, path) in [
            (
                "    token_review: {api_server: 'http://kubernetes.default.svc/'}\n",
                "storage.service_auth.token_review.api_server",
            ),
            (
                "    token_review: {api_server: 'https://kubernetes.default.svc/prefix'}\n",
                "storage.service_auth.token_review.api_server",
            ),
            (
                "    token_review: {ca_file: ''}\n",
                "storage.service_auth.token_review.ca_file",
            ),
            (
                "    token_review: {token_file: ''}\n",
                "storage.service_auth.token_review.token_file",
            ),
            ("    audience: ''\n", "storage.service_auth.audience"),
            ("    unexpected: true\n", "storage.service_auth.unexpected"),
            (
                "    token_review: {unexpected: true}\n",
                "storage.service_auth.token_review.unexpected",
            ),
        ] {
            assert_invalid(component, &format!("{CONFIG}{overrides}"), path);
        }
    }
}

#[test]
fn token_review_cache_ttl_includes_zero_and_ten_minutes() {
    for component in COMPONENTS {
        for (input, seconds) in [("0s", 0), ("10m", 600)] {
            let yaml = format!("{CONFIG}    cache_ttl: {input}\n");
            let storage = load_storage(component, &yaml, &[]).expect("valid cache TTL");
            assert_eq!(
                storage.service_auth.cache_ttl.as_std(),
                Duration::from_secs(seconds)
            );
        }
        assert_invalid(
            component,
            &format!("{CONFIG}    cache_ttl: 10m1s\n"),
            "storage.service_auth.cache_ttl",
        );
    }
}

#[test]
fn environment_overrides_apply_to_storage_and_nested_auth_settings() {
    let yaml = format!(
        "{CONFIG}  capability_keys: [{{kid: file-key, public_key_file: /keys/file.pem}}]\n"
    );
    for component in COMPONENTS {
        let storage = load_storage(
            component,
            &yaml,
            &[
                ("OBSR__STORAGE__SHARD", "0"),
                ("OBSR__STORAGE__DEFAULT_SHARD", "true"),
                ("OBSR__STORAGE__MAX_OBJECT_BYTES", "42"),
                (
                    "OBSR__STORAGE__INTERNAL_URL",
                    "https://internal.example.test/new/",
                ),
                (
                    "OBSR__STORAGE__CAPABILITY_KEYS",
                    "[{kid: Env-Key, public_key_file: /keys/env.pem}]",
                ),
                (
                    "OBSR__STORAGE__SERVICE_AUTH__ALLOWED_SERVICE_ACCOUNTS",
                    "[system:serviceaccount:obsr:dispatcher]",
                ),
                (
                    "OBSR__STORAGE__SERVICE_AUTH__TOKEN_REVIEW__API_SERVER",
                    "https://cluster.example.test/k8s/",
                ),
                ("OBSR__STORAGE__SERVICE_AUTH__CACHE_TTL", "2m"),
            ],
        )
        .expect("load storage with typed environment overrides");
        assert_eq!(storage.shard, "0");
        assert!(storage.default_shard);
        assert_eq!(storage.max_object_bytes.get(), 42);
        assert_eq!(
            storage.internal_url.as_str(),
            "https://internal.example.test/new/"
        );
        assert_eq!(storage.capability_keys.len(), 1);
        assert_eq!(storage.capability_keys[0].kid, "Env-Key");
        assert_eq!(
            storage.capability_keys[0].public_key_file.as_path(),
            Path::new("/keys/env.pem")
        );
        assert_eq!(
            storage.service_auth.allowed_service_accounts,
            ["system:serviceaccount:obsr:dispatcher"]
        );
        assert_eq!(
            storage.service_auth.token_review.api_server.as_str(),
            "https://cluster.example.test/k8s/"
        );
        assert_eq!(
            storage.service_auth.cache_ttl.as_std(),
            Duration::from_secs(120)
        );
    }
}

#[test]
fn invalid_environment_overrides_report_the_field_and_variable() {
    for component in COMPONENTS {
        for (name, input, path) in [
            (
                "OBSR__STORAGE__SERVICE_AUTH__CACHE_TTL",
                "10m1s",
                "storage.service_auth.cache_ttl",
            ),
            (
                "OBSR__STORAGE__MAX_OBJECT_BYTES",
                "0",
                "storage.max_object_bytes",
            ),
        ] {
            let error = load_storage(component, CONFIG, &[(name, input)])
                .expect_err("invalid environment override");
            assert_eq!(error.issues()[0].path(), path);
            assert_eq!(error.issues()[0].source(), &ConfigSource::Env(name.into()));
        }
    }
}

#[test]
fn storage_schemas_accept_valid_configs_and_reject_invalid_fields() {
    for component in COMPONENTS {
        let yaml = format!("{CONFIG}{}", sign_for(component));
        let options = serde_saphyr::options! { strict_booleans: true };
        let mut document: Value =
            serde_saphyr::from_str_with_options(&yaml, options).expect("parse schema test config");
        let validator = jsonschema::validator_for(&schema(component)).expect("compile schema");
        validator
            .validate(&document)
            .unwrap_or_else(|err| panic!("{component} valid configuration: {err}"));

        for invalid in [json!("bad.shard"), json!(0)] {
            document["storage"]["shard"] = invalid;
            assert!(
                !validator.is_valid(&document),
                "{component} accepted an invalid shard"
            );
        }
        document["storage"]["shard"] = json!("primary-1");

        document["storage"]["service_auth"]["allowed_service_accounts"] = json!([]);
        assert!(
            !validator.is_valid(&document),
            "{component} accepted an empty allowlist"
        );
        document["storage"]["service_auth"]["allowed_service_accounts"] =
            json!(["system:serviceaccount:obsr:api"]);

        document["storage"]["max_object_bytes"] = json!(0);
        assert!(
            !validator.is_valid(&document),
            "{component} accepted a zero object quota"
        );
    }
}
