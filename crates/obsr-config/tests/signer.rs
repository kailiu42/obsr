use std::os::unix::fs::PermissionsExt as _;
use std::{fs, path::Path, time::Duration};

use obsr_config::{
    Component, ConfigError, EnvSource, FileSource, LoadOptions, SecretFiles, check,
    components::{SignerConfig, SignerSettings},
    load,
};
use tempfile::tempdir;

const CONFIG: &str = "\
database: {url: 'postgres://obsr@localhost/obsr', max_connections: 8, min_connections: 1, acquire_timeout: 5s}
signer:
  listen: '127.0.0.1:9443'
  max_concurrency: 4
  key_cache_ttl: 5m
  service_auth:
    allowed_service_accounts: [system:serviceaccount:obsr:obsr-repostore]
";
const SERVICE_AUTH: &str =
    "  service_auth:\n    allowed_service_accounts: [system:serviceaccount:obsr:obsr-repostore]\n";
const SIGNING_ACCOUNT: &str = "system:serviceaccount:obsr:obsr-repostore";
const ADMIN_ACCOUNT: &str = "system:serviceaccount:obsr:obsr-api";
const SIGNING_ACCOUNTS_PATH: &str = "signer.service_auth.allowed_service_accounts";
const ADMIN_ACCOUNTS_PATH: &str = "signer.key_admin_service_accounts";
const PESIGN_ACCOUNT_PATH: &str = "signer.service_auth.pesign_service_account";
const PESIGN: &str =
    "  pesign:\n    allowed_packages: [{project: 'Secure:Boot', package: 'kernel:efi'}]\n";

fn options(dir: &Path, yaml: &str, backend: &str, vars: &[(&str, &str)]) -> LoadOptions {
    let path = dir.join("signer.yaml");
    fs::write(&path, format!("{yaml}  key_backend: {backend}\n")).expect("write signer config");
    LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::Vars(
            vars.iter()
                .map(|&(key, value)| (key.into(), value.into()))
                .collect(),
        ),
        ..LoadOptions::default()
    }
}

fn load_signer(yaml: &str, vars: &[(&str, &str)]) -> Result<SignerSettings, ConfigError> {
    let dir = tempdir().expect("temporary signer config directory");
    let key = dir.path().join("kek");
    fs::write(&key, "test-kek").expect("write test KEK");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("set test KEK permissions");
    let backend = format!("{{type: envelope, kek_file: '{}'}}", key.display());
    load::<SignerConfig>(&options(dir.path(), yaml, &backend, vars)).map(|config| config.signer)
}

fn invalid_backend_config(yaml: &str, backend: &str) -> ConfigError {
    let dir = tempdir().expect("temporary signer config directory");
    let options = LoadOptions {
        secret_files: SecretFiles::PathOnly,
        ..options(dir.path(), yaml, backend, &[])
    };
    check(Component::Signer, &options).expect_err("invalid signer configuration should be rejected")
}

fn assert_invalid(yaml: &str, path: &str) -> ConfigError {
    let error = invalid_backend_config(yaml, "{type: envelope, kek_file: /run/secrets/signer-kek}");
    assert_eq!(error.issues()[0].path(), path, "{error}\n{yaml}");
    error
}

#[test]
fn minimal_signer_config_loads_auth_defaults_without_key_admins() {
    let signer = load_signer(CONFIG, &[]).expect("minimal signer config");
    assert!(signer.key_admin_service_accounts.is_empty());

    let auth = signer.service_auth;
    assert_eq!(auth.audience, "obsr-signer");
    assert_eq!(auth.allowed_service_accounts, [SIGNING_ACCOUNT]);
    assert_eq!(auth.cache_ttl.as_std(), Duration::from_secs(5 * 60));
    assert_eq!(
        auth.token_review.api_server.as_str(),
        "https://kubernetes.default.svc/"
    );
    assert_eq!(
        auth.token_review.ca_file.as_path(),
        Path::new("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
    );
    assert_eq!(
        auth.token_review.token_file.as_path(),
        Path::new("/var/run/secrets/kubernetes.io/serviceaccount/token")
    );
}

#[test]
fn signer_requires_service_auth_and_a_nonempty_signing_allowlist() {
    let error = assert_invalid(&CONFIG.replace(SERVICE_AUTH, ""), "signer.service_auth");
    assert_eq!(error.issues()[0].reason(), "missing required field");

    let yaml = CONFIG.replace(&format!("[{SIGNING_ACCOUNT}]"), "[]");
    assert_invalid(&yaml, SIGNING_ACCOUNTS_PATH);
}

#[test]
fn enabled_pesign_requires_one_exact_identity_separate_from_key_administration() {
    assert_invalid(&format!("{CONFIG}{PESIGN}"), PESIGN_ACCOUNT_PATH);

    for subject in [
        "",
        "system:serviceaccount:obsr:*",
        "system:serviceaccount:obsr",
    ] {
        let yaml = format!("{CONFIG}    pesign_service_account: '{subject}'\n{PESIGN}");
        assert_invalid(&yaml, PESIGN_ACCOUNT_PATH);
    }

    let yaml = format!(
        "{CONFIG}    pesign_service_account: {ADMIN_ACCOUNT}\n{PESIGN}  key_admin_service_accounts: [{ADMIN_ACCOUNT}]\n",
    );
    assert_invalid(&yaml, PESIGN_ACCOUNT_PATH);

    let dedicated = "system:serviceaccount:obsr:isolated-repostore";
    let yaml = format!("{CONFIG}    pesign_service_account: {dedicated}\n{PESIGN}");
    let signer =
        load_signer(&yaml, &[]).expect("dedicated identity need not sign ordinary artifacts");
    assert_eq!(
        signer.service_auth.pesign_service_account.as_deref(),
        Some(dedicated),
    );
    assert_eq!(
        signer.service_auth.allowed_service_accounts,
        [SIGNING_ACCOUNT],
    );
    assert!(signer.pesign.allows("Secure:Boot", "kernel:efi"));
    assert!(!signer.pesign.allows("Secure:Boot", "kernel"));
}

#[test]
fn signer_rejects_the_storage_audience_but_accepts_a_custom_audience() {
    let yaml = format!("{CONFIG}    audience: obsr-storage\n");
    assert_invalid(&yaml, "signer.service_auth.audience");

    let yaml = format!("{CONFIG}    audience: custom-signer\n");
    let signer = load_signer(&yaml, &[]).expect("custom signer audience");
    assert_eq!(signer.service_auth.audience, "custom-signer");
}

#[test]
fn both_signer_allowlists_require_exact_service_account_subjects() {
    for invalid in [
        "obsr-api",
        "system:serviceaccount:obsr",
        "system:serviceaccount:OBSR:obsr-api",
        "*",
    ] {
        let yaml = CONFIG.replace(
            &format!("[{SIGNING_ACCOUNT}]"),
            &format!("[{SIGNING_ACCOUNT}, '{invalid}']"),
        );
        assert_invalid(&yaml, &format!("{SIGNING_ACCOUNTS_PATH}[1]"));

        let yaml =
            format!("{CONFIG}  key_admin_service_accounts: [{ADMIN_ACCOUNT}, '{invalid}']\n");
        assert_invalid(&yaml, &format!("{ADMIN_ACCOUNTS_PATH}[1]"));
    }
}

#[test]
fn signer_allows_no_key_admins_but_rejects_an_account_in_both_allowlists() {
    let yaml = format!("{CONFIG}  key_admin_service_accounts: []\n");
    let signer = load_signer(&yaml, &[]).expect("an empty key-admin allowlist is allowed");
    assert!(signer.key_admin_service_accounts.is_empty());

    let yaml =
        format!("{CONFIG}  key_admin_service_accounts: [{ADMIN_ACCOUNT}, {SIGNING_ACCOUNT}]\n");
    assert_invalid(&yaml, &format!("{ADMIN_ACCOUNTS_PATH}[1]"));
}

#[test]
fn signer_service_auth_rejects_unknown_fields() {
    let yaml = format!("{CONFIG}    unexpected: true\n");
    let error = assert_invalid(&yaml, "signer.service_auth.unexpected");
    assert_eq!(error.issues()[0].reason(), "unknown field");
}

#[test]
fn signer_max_concurrency_must_be_positive() {
    let yaml = CONFIG.replace("max_concurrency: 4", "max_concurrency: 0");
    assert_invalid(&yaml, "signer.max_concurrency");
}

#[test]
fn signer_key_cache_ttl_includes_one_second_and_one_hour() {
    for (input, seconds) in [("1s", 1), ("1h", 60 * 60)] {
        let yaml = CONFIG.replace("key_cache_ttl: 5m", &format!("key_cache_ttl: {input}"));
        let signer = load_signer(&yaml, &[]).expect("key cache TTL at an inclusive bound");
        assert_eq!(
            signer.key_cache_ttl.as_std(),
            Duration::from_secs(seconds),
            "{input}"
        );
    }
    for input in ["0s", "999ms", "1h 1s"] {
        let yaml = CONFIG.replace("key_cache_ttl: 5m", &format!("key_cache_ttl: '{input}'"));
        assert_invalid(&yaml, "signer.key_cache_ttl");
    }
}

#[test]
fn signer_rejects_legacy_file_backend_fields_without_echoing_values() {
    for backend in [
        "{type: file, secret_key_file: must-not-echo}",
        "{type: file, kek_file: must-not-echo}",
        "{type: envelope, kek_file: /run/secrets/signer-kek, secret_key_file: must-not-echo}",
    ] {
        let error = invalid_backend_config(CONFIG, backend);
        let path = error.issues()[0].path();
        assert!(
            path == "signer.key_backend" || path.starts_with("signer.key_backend."),
            "expected a key backend diagnostic, got: {path}"
        );
        assert!(
            !error.to_string().contains("must-not-echo")
                && !format!("{error:?}").contains("must-not-echo"),
            "configuration diagnostics leaked a key backend value"
        );
    }
}

#[test]
fn environment_replaces_the_yaml_key_admin_allowlist() {
    let yaml = format!("{CONFIG}  key_admin_service_accounts: [{ADMIN_ACCOUNT}]\n");
    let signer = load_signer(
        &yaml,
        &[(
            "OBSR__SIGNER__KEY_ADMIN_SERVICE_ACCOUNTS",
            r#"["system:serviceaccount:obsr:ops"]"#,
        )],
    )
    .expect("load signer key admins from the environment");
    assert_eq!(
        signer.key_admin_service_accounts,
        ["system:serviceaccount:obsr:ops"]
    );
}
