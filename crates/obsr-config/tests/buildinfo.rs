use std::fs::{self, File};
use std::path::Path;
use std::time::Duration;

use obsr_config::components::{ApiConfig, SchedulerConfig};
use obsr_config::{
    ComponentConfig, ConfigError, ConfigIssue, ConfigSource, EnvSource, FileSource, LoadOptions,
    load,
};
use serde_json::{Map, Value, json};
use tempfile::tempdir;

const ENDPOINT: &str = "http://obsr-scheduler-x86-64.obsr.svc:9444/";
const ENDPOINTS_PATH: &str = "buildinfo.endpoints";

fn sample<T: ComponentConfig>() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("samples")
        .join(format!("{}.yaml", T::COMPONENT));
    let yaml = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read sample {}: {err}", path.display()));
    let options = serde_saphyr::options! { strict_booleans: true };
    serde_saphyr::from_str_with_options(&yaml, options)
        .unwrap_or_else(|err| panic!("parse sample {}: {err}", path.display()))
}

fn fields(value: &mut Value) -> &mut Map<String, Value> {
    value.as_object_mut().expect("sample section is a mapping")
}

fn api_sample_without_buildinfo() -> Value {
    let mut api = sample::<ApiConfig>();
    fields(&mut api)
        .remove("buildinfo")
        .expect("API sample includes buildinfo");
    api
}

fn load_sample<T: ComponentConfig>(
    mut sample: Value,
    vars: &[(&str, &str)],
) -> Result<T, ConfigError> {
    let dir = tempdir().expect("temporary config directory");
    // This fixture exercises buildinfo independently of the optional API key ring.
    fields(&mut sample).remove("trigger_tokens");
    for (pointer, contents) in [
        ("/database/password_file", "sample-test-only\n"),
        ("/redis/password_file", "sample-test-only\n"),
        (
            "/oidc/introspection/client_secret_file",
            "sample-test-only\n",
        ),
        ("/oidc/web_client/client_secret_file", "sample-test-only\n"),
        (
            "/oidc/web_client/session_keys_file",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
        ),
    ] {
        if let Some(value) = sample.pointer_mut(pointer) {
            let path = dir.path().join(pointer[1..].replace('/', "-"));
            fs::write(&path, contents).expect("mount sample secret");
            *value = json!(path);
        }
    }

    let path = dir.path().join(format!("{}.yaml", T::COMPONENT));
    // JSON is valid YAML and preserves the edited scalar and mapping types.
    let file = File::create(&path).expect("create staged config");
    serde_json::to_writer(file, &sample).expect("write staged config");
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

fn assert_issue<'a>(error: &'a ConfigError, path: &str) -> &'a ConfigIssue {
    let [issue] = error.issues() else {
        panic!("expected one config issue at {path}, got {error}");
    };
    assert_eq!(issue.path(), path, "{error}");
    issue
}

fn assert_redacted(error: &ConfigError, input: &str) {
    // A short key like "0" can appear coincidentally in the temporary path.
    let source = error.issues()[0].source();
    let display = error.to_string().replacen(&source.to_string(), "", 1);
    let debug = format!("{error:?}").replacen(&format!("{source:?}"), "", 1);
    assert!(!display.contains(input), "Display leaked {input:?}");
    assert!(!debug.contains(input), "Debug leaked {input:?}");
}

#[test]
fn samples_can_omit_buildinfo() {
    let mut scheduler = sample::<SchedulerConfig>();
    fields(&mut scheduler["scheduler"])
        .remove("buildinfo")
        .expect("scheduler sample includes buildinfo");
    let scheduler =
        load_sample::<SchedulerConfig>(scheduler, &[]).expect("scheduler sample without buildinfo");
    assert!(scheduler.scheduler.buildinfo.is_none());

    let api = load_sample::<ApiConfig>(api_sample_without_buildinfo(), &[])
        .expect("API sample without buildinfo");
    assert!(api.buildinfo.is_none());
}

#[test]
fn scheduler_loads_auth_defaults_and_api_preserves_arch_keys() {
    let mut scheduler = sample::<SchedulerConfig>();
    let buildinfo = &mut scheduler["scheduler"]["buildinfo"];
    fields(buildinfo).remove("max_concurrency");
    let auth = fields(&mut buildinfo["service_auth"]);
    for field in ["audience", "token_review", "cache_ttl"] {
        auth.remove(field);
    }
    let scheduler = load_sample::<SchedulerConfig>(scheduler, &[]).expect("valid scheduler sample");
    let buildinfo = scheduler.scheduler.buildinfo.expect("buildinfo listener");
    assert_eq!(buildinfo.max_concurrency.get(), 2);
    let auth = buildinfo.service_auth;
    assert_eq!(auth.audience, "obsr-buildinfo");
    assert_eq!(auth.cache_ttl.as_std(), Duration::from_secs(5 * 60));
    let review = auth.token_review;
    assert_eq!(
        review.api_server.as_str(),
        "https://kubernetes.default.svc/"
    );
    let mount = Path::new("/var/run/secrets/kubernetes.io/serviceaccount");
    assert_eq!(review.ca_file, mount.join("ca.crt"));
    assert_eq!(review.token_file, mount.join("token"));

    let mut api = sample::<ApiConfig>();
    let expected = [
        ("x86_64", ENDPOINT),
        ("X86_64", "https://upper-scheduler.example.test:9444/"),
        ("aarch64_ilp32", "http://arm-scheduler.example.test:9444/"),
    ];
    let endpoints = fields(&mut api["buildinfo"]["endpoints"]);
    endpoints.clear();
    for (arch, endpoint) in expected {
        endpoints.insert(arch.into(), json!(endpoint));
    }
    let api = load_sample::<ApiConfig>(api, &[]).expect("valid API sample");
    let endpoints = api
        .buildinfo
        .expect("configured buildinfo routes")
        .endpoints;
    assert_eq!(endpoints.len(), expected.len());
    for (arch, endpoint) in expected {
        assert_eq!(endpoints[arch].as_str(), endpoint, "route for {arch}");
    }
}

#[test]
fn scheduler_rejects_reserved_audiences_and_empty_allowlists() {
    for audience in ["obsr-storage", "obsr-signer"] {
        let mut scheduler = sample::<SchedulerConfig>();
        scheduler["scheduler"]["buildinfo"]["service_auth"]["audience"] = json!(audience);
        let error = load_sample::<SchedulerConfig>(scheduler, &[])
            .expect_err("audience reserved for another service");
        assert_issue(&error, "scheduler.buildinfo.service_auth.audience");
    }

    let mut scheduler = sample::<SchedulerConfig>();
    scheduler["scheduler"]["buildinfo"]["service_auth"]["allowed_service_accounts"] = json!([]);
    let error = load_sample::<SchedulerConfig>(scheduler, &[])
        .expect_err("empty service account allowlist");
    assert_issue(
        &error,
        "scheduler.buildinfo.service_auth.allowed_service_accounts",
    );
}

#[test]
fn scheduler_rejects_zero_concurrency_in_yaml_and_environment() {
    const PATH: &str = "scheduler.buildinfo.max_concurrency";
    const ENV: &str = "OBSR__SCHEDULER__BUILDINFO__MAX_CONCURRENCY";

    let mut scheduler = sample::<SchedulerConfig>();
    scheduler["scheduler"]["buildinfo"]["max_concurrency"] = json!(0);
    let error = load_sample::<SchedulerConfig>(scheduler, &[]).expect_err("zero in YAML");
    assert_issue(&error, PATH);

    let error = load_sample::<SchedulerConfig>(sample::<SchedulerConfig>(), &[(ENV, "0")])
        .expect_err("zero in environment");
    let issue = assert_issue(&error, PATH);
    assert_eq!(issue.source(), &ConfigSource::Env(ENV.into()));
}

#[test]
fn api_rejects_invalid_and_credentialed_endpoints_without_echoing_values() {
    for endpoint in [
        "ftp://example.test/",
        "unix:/scheduler.sock",
        "not-a-url",
        "https://u:must-not-echo@example.test/",
        "https://example.test/?token=must-not-echo",
    ] {
        let mut api = sample::<ApiConfig>();
        api["buildinfo"]["endpoints"]["x86_64"] = json!(endpoint);
        let error = load_sample::<ApiConfig>(api, &[]).expect_err("invalid buildinfo endpoint");
        assert_issue(&error, "buildinfo.endpoints.x86_64");
        assert_redacted(&error, "must-not-echo");
    }
}

#[test]
fn api_rejects_invalid_arch_keys_and_empty_maps_without_echoing_keys() {
    let mut long_key = "é".repeat(100);
    long_key.push('a');
    for arch in ["x86.64", "0", "a b", "must-not-echo:x", &long_key] {
        let mut api = sample::<ApiConfig>();
        let endpoints = fields(&mut api["buildinfo"]["endpoints"]);
        endpoints.clear();
        endpoints.insert(arch.into(), json!(ENDPOINT));
        let error = load_sample::<ApiConfig>(api, &[]).expect_err("invalid architecture key");
        let issue = assert_issue(&error, ENDPOINTS_PATH);
        assert!(matches!(issue.source(), ConfigSource::File { .. }));
        assert_redacted(&error, arch);
    }

    let mut api = sample::<ApiConfig>();
    api["buildinfo"]["endpoints"] = json!({});
    let error = load_sample::<ApiConfig>(api, &[]).expect_err("empty endpoint map");
    assert_issue(&error, ENDPOINTS_PATH);
}

#[test]
fn buildinfo_rejects_unknown_fields() {
    for (parent, key, path) in [
        (
            "/scheduler/buildinfo",
            "token_path",
            "scheduler.buildinfo.token_path",
        ),
        (
            "/scheduler/buildinfo/service_auth",
            "extra",
            "scheduler.buildinfo.service_auth.extra",
        ),
    ] {
        let mut scheduler = sample::<SchedulerConfig>();
        let section = scheduler
            .pointer_mut(parent)
            .expect("sample buildinfo section");
        fields(section).insert(key.into(), json!("unexpected"));
        let error = load_sample::<SchedulerConfig>(scheduler, &[])
            .expect_err("unknown scheduler buildinfo field");
        assert_eq!(assert_issue(&error, path).reason(), "unknown field");
    }
    for (key, path) in [
        ("token_file", "buildinfo.token_file"),
        ("extra", "buildinfo.extra"),
    ] {
        let mut api = sample::<ApiConfig>();
        fields(&mut api["buildinfo"]).insert(key.into(), json!("unexpected"));
        let error = load_sample::<ApiConfig>(api, &[]).expect_err("unknown API buildinfo field");
        assert_eq!(assert_issue(&error, path).reason(), "unknown field");
    }
}

#[test]
fn environment_can_enable_buildinfo_only_with_a_whole_endpoint_map() {
    let mapping = format!("{{x86_64: \"{ENDPOINT}\"}}");
    let api = load_sample::<ApiConfig>(
        api_sample_without_buildinfo(),
        &[("OBSR__BUILDINFO__ENDPOINTS", &mapping)],
    )
    .expect("enable API buildinfo through the environment");
    let endpoints = api
        .buildinfo
        .expect("environment-enabled buildinfo")
        .endpoints;
    assert_eq!(endpoints["x86_64"].as_str(), ENDPOINT);

    let name = "OBSR__BUILDINFO__ENDPOINTS__X86_64";
    let error = load_sample::<ApiConfig>(api_sample_without_buildinfo(), &[(name, ENDPOINT)])
        .expect_err("per-architecture environment override");
    let issue = assert_issue(&error, "buildinfo.endpoints.x86_64");
    assert_eq!(issue.source(), &ConfigSource::Env(name.into()));
}
