use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use obsr_config::{
    Component, ConfigError, EnvSource, FileSource, LoadOptions, SecretFiles, check,
    components::ApiConfig, load,
};
use tempfile::tempdir;

const API: &str = "\
database:
  url: postgres://obsr@localhost/obsr
redis:
  url: redis://localhost
public:
  domain_mode: single
  api_url: https://api.example.test
oidc:
  issuer: https://idp.example.test
  audiences: [obsr]
  clock_skew: 15s
  jwks_cache_ttl: 10m
";
const FIRST_KEY_FILE: &str = "trigger_tokens.keys[0].key_file";
const SECOND_KEY_FILE: &str = "trigger_tokens.keys[1].key_file";
const OLD: [u8; 32] = [0xfb; 32];
const NEW: [u8; 32] = [0xff; 32];

fn options(dir: &Path, config: &str) -> LoadOptions {
    let path = dir.join("api.yaml");
    fs::write(&path, format!("{API}{config}")).expect("write API config");
    LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::None,
        secret_files: SecretFiles::Read,
    }
}

fn mount(dir: &Path, name: &str, contents: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, contents).expect("write secret fixture");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("set secret permissions");
    path
}

fn ring(active: &str, keys: &[(&str, &Path)]) -> String {
    let mut yaml = format!("trigger_tokens:\n  active_kid: '{active}'\n");
    if keys.is_empty() {
        yaml.push_str("  keys: []\n");
    } else {
        yaml.push_str("  keys:\n");
        for (kid, path) in keys {
            writeln!(
                yaml,
                "    - kid: '{kid}'\n      key_file: '{}'",
                path.display()
            )
            .expect("write key entry");
        }
    }
    yaml
}

fn issue(error: &ConfigError, path: &str, reason: &str) {
    assert!(
        error
            .issues()
            .iter()
            .any(|entry| entry.path() == path && entry.reason() == reason),
        "expected {path}: {reason}; got {error}",
    );
}

fn redacted(error: &ConfigError, markers: &[&str]) {
    let mut current: Option<&dyn Error> = Some(error);
    while let Some(cause) = current {
        let display = cause.to_string();
        let debug = format!("{cause:?}");
        for &marker in markers.iter().filter(|marker| !marker.is_empty()) {
            assert!(!display.contains(marker) && !debug.contains(marker));
        }
        current = cause.source();
    }
}

#[test]
fn operation_tokens_are_opt_in_and_require_their_own_key_ring() {
    let dir = tempdir().expect("temporary directory");
    let opts = options(
        dir.path(),
        "signer: {endpoint: 'http://signer.example.test/'}\n",
    );
    let config = load::<ApiConfig>(&opts).expect("existing API configuration");
    assert!(config.trigger_tokens.is_none());

    for (yaml, path) in [
        ("trigger_tokens: {keys: []}\n", "trigger_tokens.active_kid"),
        ("trigger_tokens: {active_kid: old}\n", "trigger_tokens.keys"),
        (
            "trigger_tokens: {active_kid: old, keys: [{kid: old}]}\n",
            FIRST_KEY_FILE,
        ),
    ] {
        let error = load::<ApiConfig>(&options(dir.path(), yaml)).expect_err("incomplete key ring");
        issue(&error, path, "missing required field");
    }
}

#[test]
fn rotation_allows_previous_keys_to_remain_without_making_them_active() {
    let dir = tempdir().expect("temporary directory");
    let old_encoded = STANDARD.encode(OLD);
    let new_encoded = URL_SAFE_NO_PAD.encode(NEW);
    let old = mount(dir.path(), "old", &format!("{old_encoded}\n"), 0o400);
    let new = mount(dir.path(), "new", &new_encoded, 0o440);
    let opts = options(dir.path(), &ring("new", &[("old", &old), ("new", &new)]));
    let config = load::<ApiConfig>(&opts).expect("read both keys during rotation");
    let debug = format!("{config:?}");
    for marker in [&old_encoded, &new_encoded] {
        assert!(!debug.contains(marker.as_str()));
    }
    let tokens = config.trigger_tokens.expect("configured key ring");
    assert_eq!(tokens.active_kid, "new");
    let key = |kid: &str| {
        tokens
            .keys
            .iter()
            .find(|key| key.kid == kid)
            .and_then(|key| key.decode())
    };
    assert!(key(&tokens.active_kid) == Some(NEW));
    assert!(key("old") == Some(OLD));
}

#[test]
fn key_ring_rejects_bad_rotation_even_in_path_only_checks() {
    let dir = tempdir().expect("temporary directory");
    let unavailable = dir.path().join("unmounted-key");
    let unavailable = unavailable.as_path();
    let five = [("old", unavailable); 5];
    for (active, keys, path, reason) in [
        (
            "old",
            &[][..],
            "trigger_tokens.keys",
            "must contain between one and four keys",
        ),
        (
            "old",
            &five[..],
            "trigger_tokens.keys",
            "must contain between one and four keys",
        ),
        (
            "new",
            &[("old", unavailable)],
            "trigger_tokens.active_kid",
            "must appear in keys",
        ),
        (
            "invalid.id",
            &[("old", unavailable)],
            "trigger_tokens.active_kid",
            "must match [A-Za-z0-9_-]{1,64}",
        ),
        (
            "old",
            &[("old", unavailable), ("invalid.id", unavailable)],
            "trigger_tokens.keys[1].kid",
            "must match [A-Za-z0-9_-]{1,64}",
        ),
        (
            "old",
            &[("old", unavailable), ("old", unavailable)],
            "trigger_tokens.keys[1].kid",
            "must be unique",
        ),
    ] {
        let mut opts = options(dir.path(), &ring(active, keys));
        opts.secret_files = SecretFiles::PathOnly;
        let error = check(Component::Api, &opts).expect_err("invalid key ring structure");
        issue(&error, path, reason);
    }
}

#[test]
fn only_path_preflight_skips_reading_key_material() {
    let dir = tempdir().expect("temporary directory");
    let missing = dir.path().join("unmounted-key-marker");
    let mut opts = options(dir.path(), &ring("active", &[("active", &missing)]));
    let error = load::<ApiConfig>(&opts).expect_err("missing key file");
    issue(&error, FIRST_KEY_FILE, "secret file not found");
    redacted(&error, &["unmounted-key-marker"]);

    opts.secret_files = SecretFiles::PathOnly;
    check(Component::Api, &opts).expect("validate before mounting");
    load::<ApiConfig>(&opts).expect_err("runtime configuration cannot skip secret files");

    let malformed = [
        (
            "invalid-base64-marker?".to_owned(),
            0o400,
            "must contain exactly 32 bytes encoded as base64",
        ),
        (
            STANDARD.encode([0xfb; 31]),
            0o400,
            "must contain exactly 32 bytes encoded as base64",
        ),
        (
            STANDARD.encode(OLD),
            0o444,
            "secret file must not grant permissions to other users",
        ),
        ("\n".to_owned(), 0o400, "secret file is empty"),
    ];
    for (index, (contents, mode, reason)) in malformed.into_iter().enumerate() {
        let name = format!("mounted-key-marker-{index}");
        let key = mount(dir.path(), &name, &contents, mode);
        let mut opts = options(dir.path(), &ring("active", &[("active", &key)]));
        let error = check(Component::Api, &opts).expect_err("full check must inspect the key file");
        issue(&error, FIRST_KEY_FILE, reason);
        redacted(
            &error,
            &["mounted-key-marker", contents.trim_end_matches('\n')],
        );

        opts.secret_files = SecretFiles::PathOnly;
        check(Component::Api, &opts).expect("skip contents and permissions only");
    }

    let mut opts = options(dir.path(), &ring("active", &[("active", Path::new(""))]));
    opts.secret_files = SecretFiles::PathOnly;
    let error = check(Component::Api, &opts).expect_err("empty key file path");
    issue(
        &error,
        FIRST_KEY_FILE,
        "expected a nonempty secret file path without NUL bytes",
    );
}

#[test]
fn yaml_and_environment_cannot_supply_inline_key_material() {
    let dir = tempdir().expect("temporary directory");
    let inline = "inline-key-marker";
    let yaml =
        format!("trigger_tokens: {{active_kid: active, keys: [{{kid: active, key: {inline}}}]}}\n");
    let error = load::<ApiConfig>(&options(dir.path(), &yaml)).expect_err("plaintext YAML key");
    issue(
        &error,
        "trigger_tokens.keys[0].key",
        "plaintext secrets are not allowed in YAML",
    );
    redacted(&error, &[inline]);

    let mut opts = options(dir.path(), "trigger_tokens: {active_kid: active}\n");
    opts.env = EnvSource::Vars(vec![(
        "OBSR__TRIGGER_TOKENS__KEYS".into(),
        format!("[{{kid: active, key: {inline}}}]"),
    )]);
    opts.secret_files = SecretFiles::PathOnly;
    let error = check(Component::Api, &opts).expect_err("plaintext environment key");
    issue(
        &error,
        "trigger_tokens.keys[0].key",
        "this secret must be read from a file; direct values are not accepted",
    );
    redacted(&error, &[inline]);
}

#[test]
fn rejects_duplicate_material_even_when_the_encoding_differs() {
    let dir = tempdir().expect("temporary directory");
    let first = mount(dir.path(), "first", &STANDARD.encode(OLD), 0o400);
    let second = mount(dir.path(), "second", &URL_SAFE_NO_PAD.encode(OLD), 0o400);
    let opts = options(
        dir.path(),
        &ring("second", &[("first", &first), ("second", &second)]),
    );
    let error = load::<ApiConfig>(&opts).expect_err("duplicate decoded key material");
    issue(&error, SECOND_KEY_FILE, "key material must be unique");
}

#[test]
fn rejects_material_shared_with_any_loaded_web_session_key() {
    let dir = tempdir().expect("temporary directory");
    let current = mount(dir.path(), "trigger-current", &STANDARD.encode(NEW), 0o400);
    let previous = mount(dir.path(), "trigger-previous", &STANDARD.encode(OLD), 0o400);
    let session_encoded = URL_SAFE_NO_PAD.encode(OLD);
    let sessions = format!("{}\n{session_encoded}\n", STANDARD.encode([0; 32]));
    let session_file = mount(dir.path(), "sessions", &sessions, 0o400);
    let client_secret_file = mount(dir.path(), "client-secret", "web-client-secret", 0o400);
    let yaml = format!(
        "  web_client:\n    client_id: web\n    scopes: [openid]\n    client_secret_file: '{}'\n    session_keys_file: '{}'\n{}",
        client_secret_file.display(),
        session_file.display(),
        ring("current", &[("current", &current), ("previous", &previous)]),
    );
    let mut opts = options(dir.path(), &yaml);
    let error = load::<ApiConfig>(&opts).expect_err("keys must be independent across rings");
    issue(
        &error,
        SECOND_KEY_FILE,
        "key material must not be reused from web session keys",
    );
    redacted(&error, &[&session_encoded, &STANDARD.encode(OLD)]);

    opts.env = EnvSource::Vars(vec![(
        "OBSR__OIDC__WEB_CLIENT__SESSION_KEYS".into(),
        STANDARD.encode([0; 32]),
    )]);
    load::<ApiConfig>(&opts).expect("compare with effective session keys, not an overridden file");
}
