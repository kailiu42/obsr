use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use obsr_config::{
    Component, ConfigError, EnvSource, FileSource, LoadOptions, SecretFiles, check,
    components::{ApiConfig, CursorKeys, McpConfig},
    load,
};
use serde_json::{Value, json};
use tempfile::NamedTempFile;

const API_YAML: &str = "\
database:
  url: postgresql://obsr@postgres.example.test/obsr
  max_connections: 8
  min_connections: 1
  acquire_timeout: 5s
redis:
  url: rediss://valkey.example.test/0
public:
  domain_mode: single
  api_url: https://api.example.test
oidc:
  issuer: https://idp.example.test/realms/obsr
  clock_skew: 15s
  jwks_cache_ttl: 10m
";
const ROOT: &str = "https://mcp.example.test";
const PATH_KEYS: [&str; 3] = ["cert_file", "key_file", "client_ca_file"];
const CURSOR_KEYS_PATH: &str = "mcp.cursor_keys_file";
const CURRENT: [u8; 32] = [0xfb; 32];
const PREVIOUS: [u8; 32] = [0xff; 32];

fn listener(resource: &str) -> Value {
    json!({
        "listen": "127.0.0.1:8443",
        "cert_file": "not-mounted/server.crt",
        "key_file": "not-mounted/server.key",
        "client_ca_file": "not-mounted/workload-ca.crt",
        "resource": resource,
    })
}

fn load_api(mcp: Option<&Value>, audiences: &[&str]) -> Result<ApiConfig, ConfigError> {
    let (_file, options) = api_options(mcp, audiences, None, None);
    load(&options)
}

fn api_options(
    mcp: Option<&Value>,
    audiences: &[&str],
    web_client: Option<&Value>,
    trigger_tokens: Option<&Value>,
) -> (NamedTempFile, LoadOptions) {
    let mut file = NamedTempFile::new().expect("create config file");
    writeln!(file, "{API_YAML}  audiences: {}", json!(audiences)).expect("write API config");
    if let Some(web_client) = web_client {
        writeln!(file, "  web_client: {web_client}").expect("write Web UI config");
    }
    if let Some(mcp) = mcp {
        writeln!(file, "mcp: {mcp}").expect("write MCP config");
    }
    if let Some(trigger_tokens) = trigger_tokens {
        writeln!(file, "trigger_tokens: {trigger_tokens}").expect("write operation token config");
    }
    let options = LoadOptions {
        file: FileSource::Path(file.path().to_owned()),
        env: EnvSource::None,
        ..LoadOptions::default()
    };
    (file, options)
}

fn mount(contents: &str, mode: u32) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("create secret file");
    file.as_file()
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .expect("set secret file permissions");
    file.write_all(contents.as_bytes()).expect("write secret");
    file
}

fn listener_with_key_file(path: &Path) -> Value {
    let mut mcp = listener(ROOT);
    mcp["cursor_keys_file"] = json!(path);
    mcp
}

fn assert_cursor_issue(error: &ConfigError, reason: &str, secrets: &[&str]) {
    assert_issue(error, CURSOR_KEYS_PATH);
    assert_eq!(error.issues()[0].reason(), reason);
    assert_redacted(error, secrets);
}

fn assert_redacted(error: &ConfigError, secrets: &[&str]) {
    let display = error.to_string();
    let debug = format!("{error:?}");
    for &secret in secrets.iter().filter(|secret| !secret.trim().is_empty()) {
        assert!(!display.contains(secret));
        assert!(!debug.contains(secret));
    }
}

fn assert_issue(error: &ConfigError, path: &str) {
    let [issue] = error.issues() else {
        panic!("expected one issue at {path}: {error}");
    };
    assert_eq!(issue.path(), path, "{error}");
}

#[test]
fn old_api_config_loads_with_mcp_disabled() {
    let api = load_api(None, &[ROOT]).expect("load API without MCP");
    assert!(api.mcp.is_none());
}

#[test]
fn mcp_loads_without_opening_tls_files() {
    let api = load_api(Some(&listener(ROOT)), &["obsr-api"]).expect("load MCP listener");
    let mcp: McpConfig = api.mcp.expect("MCP enabled");
    assert_eq!(mcp.listen.to_string(), "127.0.0.1:8443");
    assert_eq!(mcp.cert_file.as_path(), Path::new("not-mounted/server.crt"));
    assert_eq!(mcp.key_file.as_path(), Path::new("not-mounted/server.key"));
    assert_eq!(
        mcp.client_ca_file.as_path(),
        Path::new("not-mounted/workload-ca.crt")
    );
    assert_eq!(mcp.rw_audience(), ROOT);
    assert_eq!(mcp.ro_audience(), "https://mcp.example.test/readonly");
    assert!(mcp.cursor_keys().is_none());
}

#[test]
fn mcp_requires_all_listener_fields() {
    for key in [
        "listen",
        "cert_file",
        "key_file",
        "client_ca_file",
        "resource",
    ] {
        let mut mcp = listener(ROOT);
        mcp.as_object_mut().expect("listener mapping").remove(key);
        let error = load_api(Some(&mcp), &["obsr-api"]).expect_err("required MCP field");
        assert_issue(&error, &format!("mcp.{key}"));
    }
}

#[test]
fn mcp_rejects_blank_tls_paths() {
    for key in PATH_KEYS {
        for path in ["", " \t ", "\u{2003}"] {
            let mut mcp = listener(ROOT);
            mcp[key] = json!(path);
            let error = load_api(Some(&mcp), &["obsr-api"]).expect_err("blank TLS path");
            assert_issue(&error, &format!("mcp.{key}"));
        }
    }
}

#[test]
fn mcp_rejects_unknown_fields_including_issuer_override() {
    let mut mcp = listener(ROOT);
    mcp["issuer"] = json!("https://other.example.test");
    let error = load_api(Some(&mcp), &["obsr-api"]).expect_err("MCP uses the API issuer");
    assert_issue(&error, "mcp.issuer");
}

#[test]
fn mcp_rejects_invalid_resource_origins() {
    for resource in [
        "",
        "http://mcp.example.test",
        "https://",
        "https:///mcp.example.test",
        "https:mcp.example.test",
        "https:/mcp.example.test",
        "https://mcp.example.test:",
        "https://mcp.example.test:65536",
        " https://mcp.example.test",
        "https://mcp.example.test/\n",
        "https://mcp.exa\tmple.test",
        "https://mcp.example.test\u{1b}",
        "https://mcp.example.test\\",
        "https://mcp.example.test//",
        "https://mcp.example.test/mcp",
        "https://mcp.example.test/.",
        "https://mcp.example.test/./",
        "https://mcp.example.test/hidden/..",
        "https://mcp.example.test/hidden/%2e%2E",
        "https://mcp.example.test/%2F",
        "https://mcp.example.test?",
        "https://mcp.example.test#",
        "https://mcp.example.test/?query=1",
        "https://mcp.example.test/#fragment",
        "https://@mcp.example.test",
        "https://:@mcp.example.test",
        "https://user@mcp.example.test",
        "https://%6dcp.example.test",
        "https://127.1",
    ] {
        let Err(error) = load_api(Some(&listener(resource)), &["obsr-api"]) else {
            panic!("accepted invalid origin {resource:?}");
        };
        assert_issue(&error, "mcp.resource");
    }
}

#[test]
fn mcp_resource_errors_redact_credentials() {
    let resource = "https://mcp-user-sentinel:mcp-password-sentinel@mcp.example.test";
    let error = load_api(Some(&listener(resource)), &["obsr-api"]).expect_err("credentials in URL");
    assert_issue(&error, "mcp.resource");
    for secret in ["mcp-user-sentinel", "mcp-password-sentinel"] {
        assert!(!error.to_string().contains(secret));
        assert!(!format!("{error:?}").contains(secret));
    }
}

#[test]
fn mcp_audiences_canonicalize_scheme_host_and_port_and_omit_the_root_slash() {
    for (resource, root, read_only) in [
        (
            "HTTPS://MCP.Example.Test:443/",
            ROOT,
            "https://mcp.example.test/readonly",
        ),
        (
            "https://mcp.example.test:8443",
            "https://mcp.example.test:8443",
            "https://mcp.example.test:8443/readonly",
        ),
        (
            "https://[2001:0DB8::1]:8443/",
            "https://[2001:db8::1]:8443",
            "https://[2001:db8::1]:8443/readonly",
        ),
    ] {
        let api = load_api(Some(&listener(resource)), &["obsr-api"]).expect("load MCP listener");
        let mcp = api.mcp.expect("MCP enabled");
        assert_eq!(mcp.rw_audience(), root, "{resource}");
        assert_eq!(mcp.ro_audience(), read_only, "{resource}");
    }
}

#[test]
fn mcp_audiences_must_be_distinct_from_exact_public_audiences() {
    let mcp = listener("https://MCP.Example.Test:443/");
    for audience in [ROOT, "https://mcp.example.test/readonly"] {
        let error = load_api(Some(&mcp), &["obsr-api", audience]).expect_err("shared JWT audience");
        assert_issue(&error, "oidc.audiences");
    }
    load_api(
        Some(&mcp),
        &[
            "https://mcp.example.test/",
            "https://MCP.Example.Test/readonly",
        ],
    )
    .expect("public audiences are compared as exact strings");
}

#[test]
fn one_cursor_key_can_be_loaded_from_an_environment_file_path() {
    let file = mount(&STANDARD.encode(CURRENT), 0o400);
    let (_config_file, mut options) = api_options(Some(&listener(ROOT)), &["obsr-api"], None, None);
    options.env = EnvSource::Vars(vec![(
        "OBSR__MCP__CURSOR_KEYS_FILE".into(),
        file.path().display().to_string(),
    )]);
    let api: ApiConfig = load(&options).expect("load cursor key from environment file path");
    let keys: CursorKeys = api
        .mcp
        .expect("MCP enabled")
        .cursor_keys()
        .expect("cursor keys");
    assert!(keys.issuing() == &CURRENT);
    assert!(keys.all() == [CURRENT]);
}

#[test]
fn cursor_rotation_keeps_file_order_and_does_not_expose_key_material_in_debug() {
    let current = URL_SAFE_NO_PAD.encode(CURRENT);
    let previous = STANDARD.encode(PREVIOUS);
    let file = mount(&format!("\t{current}  \r\n  {previous}\n"), 0o600);
    let api = load_api(Some(&listener_with_key_file(file.path())), &["obsr-api"])
        .expect("load rotating cursor keys");
    let config_debug = format!("{api:?}");
    let keys = api
        .mcp
        .expect("MCP enabled")
        .cursor_keys()
        .expect("cursor keys");
    assert!(keys.issuing() == &CURRENT);
    assert!(keys.all() == [CURRENT, PREVIOUS]);
    assert_eq!(format!("{keys:?}"), "CursorKeys(***)");
    for secret in [&current, &previous] {
        assert!(!config_debug.contains(secret.as_str()));
    }
}

#[test]
fn cursor_keys_allow_all_base64_forms_at_the_four_key_limit() {
    let materials = [CURRENT, PREVIOUS, [0xfe; 32], [0xfc; 32]];
    let contents = [
        STANDARD.encode(materials[0]),
        STANDARD_NO_PAD.encode(materials[1]),
        URL_SAFE.encode(materials[2]),
        URL_SAFE_NO_PAD.encode(materials[3]),
    ]
    .join(" ");
    let file = mount(&contents, 0o400);
    let api = load_api(Some(&listener_with_key_file(file.path())), &["obsr-api"])
        .expect("load four cursor keys");
    let keys = api
        .mcp
        .expect("MCP enabled")
        .cursor_keys()
        .expect("cursor keys");
    assert!(keys.all() == materials);
}

#[test]
fn cursor_key_errors_are_at_the_file_setting_and_redacted() {
    let current = STANDARD.encode(CURRENT);
    let alternate = URL_SAFE_NO_PAD.encode(CURRENT);
    let invalid = [
        ("".to_owned(), "secret file is empty"),
        (" \n\t".to_owned(), "must contain between one and four keys"),
        (
            (0..5)
                .map(|byte| STANDARD.encode([byte; 32]))
                .collect::<Vec<_>>()
                .join(" "),
            "must contain between one and four keys",
        ),
        (
            STANDARD.encode([0; 31]),
            "each key must contain exactly 32 bytes encoded as base64",
        ),
        (
            STANDARD.encode([0; 33]),
            "each key must contain exactly 32 bytes encoded as base64",
        ),
        (
            "invalid-cursor-key-marker?".to_owned(),
            "each key must contain exactly 32 bytes encoded as base64",
        ),
        (
            format!("{current} {alternate}"),
            "key material must be unique",
        ),
    ];
    for (contents, reason) in invalid {
        let file = mount(&contents, 0o400);
        let error = load_api(Some(&listener_with_key_file(file.path())), &["obsr-api"])
            .expect_err("reject invalid cursor keys");
        assert_cursor_issue(
            &error,
            reason,
            &contents.split_whitespace().collect::<Vec<_>>(),
        );
    }
}

#[test]
fn cursor_keys_cannot_reuse_any_session_or_operation_token_key() {
    let current = STANDARD.encode(CURRENT);
    let previous = STANDARD.encode(PREVIOUS);
    let previous_alt = URL_SAFE_NO_PAD.encode(PREVIOUS);
    let other = STANDARD.encode([0; 32]);
    let cursor_file = mount(&format!("{current}\n{previous}"), 0o400);
    let client_secret = mount("client-secret-fixture", 0o400);
    let session_file = mount(&format!("{other}\n{previous_alt}"), 0o400);
    let current_token_file = mount(&other, 0o440);
    let previous_token_file = mount(&previous_alt, 0o440);
    let web_client = json!({
        "client_id": "web",
        "scopes": ["openid"],
        "client_secret_file": client_secret.path(),
        "session_keys_file": session_file.path(),
    });
    let trigger_tokens = json!({
        "active_kid": "current",
        "keys": [
            {"kid": "current", "key_file": current_token_file.path()},
            {"kid": "previous", "key_file": previous_token_file.path()},
        ],
    });
    let listener = listener_with_key_file(cursor_file.path());
    for (web_client, trigger_tokens, reason) in [
        (
            Some(&web_client),
            None,
            "key material must not be reused from web session keys",
        ),
        (
            None,
            Some(&trigger_tokens),
            "key material must not be reused from operation token keys",
        ),
    ] {
        let (_file, options) =
            api_options(Some(&listener), &["obsr-api"], web_client, trigger_tokens);
        let error = load::<ApiConfig>(&options).expect_err("reject reused cursor material");
        assert_cursor_issue(&error, reason, &[&previous, &previous_alt]);
    }
}

#[test]
fn cursor_keys_reject_inline_values_in_yaml_and_environment() {
    let inline = STANDARD.encode(CURRENT);
    let mut mcp = listener(ROOT);
    mcp["cursor_keys"] = json!(inline);
    let error = load_api(Some(&mcp), &["obsr-api"]).expect_err("reject inline YAML");
    assert_issue(&error, "mcp.cursor_keys");
    assert_eq!(
        error.issues()[0].reason(),
        "plaintext secrets are not allowed in YAML"
    );
    assert_redacted(&error, &[&inline]);

    let (_file, mut options) = api_options(Some(&listener(ROOT)), &["obsr-api"], None, None);
    options.env = EnvSource::Vars(vec![("OBSR__MCP__CURSOR_KEYS".into(), inline.clone())]);
    let error = load::<ApiConfig>(&options).expect_err("reject inline environment value");
    assert_issue(&error, "mcp.cursor_keys");
    assert_eq!(
        error.issues()[0].reason(),
        "this secret must be read from a file; direct values are not accepted",
    );
    assert_redacted(&error, &[&inline]);
}

#[test]
fn cursor_key_files_allow_fs_group_but_not_other_users() {
    let encoded = STANDARD.encode(CURRENT);
    for mode in [0o400, 0o440] {
        let file = mount(&encoded, mode);
        let api = load_api(Some(&listener_with_key_file(file.path())), &["obsr-api"])
            .expect("load a private cursor key file, including a Kubernetes fsGroup mount");
        let keys = api
            .mcp
            .and_then(|mcp| mcp.cursor_keys())
            .expect("load cursor keys");
        assert_eq!(keys.issuing(), &CURRENT);
    }
    for mode in [0o404, 0o444] {
        let file = mount(&encoded, mode);
        let error = load_api(Some(&listener_with_key_file(file.path())), &["obsr-api"])
            .expect_err("reject cursor key accessible to other users");
        assert_cursor_issue(
            &error,
            "secret file must not grant permissions to other users",
            &[&encoded],
        );
    }
}

#[test]
fn path_only_cursor_validation_skips_contents_and_permissions_but_checks_paths() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let missing = dir.path().join("missing-cursor-key");
    let malformed = mount("invalid-cursor-key-marker?", 0o400);
    let publicly_readable = mount(&STANDARD.encode(CURRENT), 0o444);
    for (path, reason) in [
        (missing.as_path(), "secret file not found"),
        (
            malformed.path(),
            "each key must contain exactly 32 bytes encoded as base64",
        ),
        (
            publicly_readable.path(),
            "secret file must not grant permissions to other users",
        ),
    ] {
        let (_file, mut options) = api_options(
            Some(&listener_with_key_file(path)),
            &["obsr-api"],
            None,
            None,
        );
        let error = check(Component::Api, &options).expect_err("inspect the key file");
        assert_cursor_issue(
            &error,
            reason,
            &["missing-cursor-key", "invalid-cursor-key-marker?"],
        );
        options.secret_files = SecretFiles::PathOnly;
        check(Component::Api, &options).expect("skip cursor contents and permissions");
    }
    for path in ["", "file\0path"] {
        let (_file, mut options) = api_options(
            Some(&listener_with_key_file(Path::new(path))),
            &["obsr-api"],
            None,
            None,
        );
        options.secret_files = SecretFiles::PathOnly;
        let error = check(Component::Api, &options).expect_err("invalid cursor key path");
        assert_cursor_issue(
            &error,
            "expected a nonempty secret file path without NUL bytes",
            &[path],
        );
    }
}
