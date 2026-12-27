use std::{fs, time::Duration};

use obsr_config::components::CachestoreConfig;
use obsr_config::{Component, ConfigError, EnvSource, FileSource, LoadOptions, SecretFiles, check};
use serde_json::{Value, json};

fn load_sample(edit: impl FnOnce(&mut Value)) -> Result<CachestoreConfig, ConfigError> {
    let mut sample: Value =
        serde_saphyr::from_str(include_str!("../samples/cachestore.yaml")).expect("parse sample");
    edit(&mut sample);
    let dir = tempfile::tempdir().expect("create config directory");
    let path = dir.path().join("cachestore.yaml");
    fs::write(
        &path,
        serde_json::to_vec(&sample).expect("serialize config"),
    )
    .expect("write config");
    check(
        Component::Cachestore,
        &LoadOptions {
            file: FileSource::Path(path),
            env: EnvSource::None,
            secret_files: SecretFiles::PathOnly,
        },
    )?;
    Ok(serde_json::from_value(sample).expect("decode checked cachestore config"))
}

#[test]
fn retains_downloads_by_default_and_accepts_an_explicit_retention() {
    let defaults = load_sample(|_| {}).expect("load cache defaults").gc;
    assert_eq!(defaults.download_retention, None);
    assert_eq!(defaults.min_idle.as_std(), Duration::from_secs(3_600));
    assert_eq!(defaults.plan_grace.as_std(), Duration::from_secs(86_400));
    assert_eq!(
        defaults.hashequiv_retention.as_std(),
        Duration::from_secs(30 * 86_400)
    );
    let configured = load_sample(|config| config["gc"] = json!({"download_retention": "7d"}))
        .expect("load download retention")
        .gc;
    assert_eq!(
        configured
            .download_retention
            .map(|duration| duration.as_std()),
        Some(Duration::from_secs(7 * 86_400))
    );
}

#[test]
fn requires_a_fetch_only_audience_and_identity() {
    let error = load_sample(|config| {
        config["storage"]["fetch_auth"] = config["storage"]["service_auth"].clone();
    })
    .expect_err("regular storage identity must not authorize download ingestion");
    let paths: Vec<_> = error.issues().iter().map(|issue| issue.path()).collect();
    assert!(paths.contains(&"storage.fetch_auth.audience"));
    assert!(paths.contains(&"storage.fetch_auth.allowed_service_accounts"));
}

#[test]
fn planner_credentials_use_a_separate_audience_and_bounded_sessions() {
    let enabled = load_sample(|config| {
        config["storage"]["planner_auth"] = json!({
            "audience": "obsr.planner.service.v1",
            "allowed_service_accounts": config["storage"]["service_auth"]["allowed_service_accounts"],
        });
        config["storage"]["planner_bbserv_max_session"] = json!("15m");
    })
    .expect("planner with a separate reader credential");
    assert_eq!(
        enabled
            .storage
            .planner_bbserv_max_session
            .map(|d| d.as_std()),
        Some(Duration::from_secs(900))
    );

    let error = load_sample(|config| {
        config["storage"]["planner_auth"] = config["storage"]["fetch_auth"].clone();
        config["storage"]["planner_bbserv_max_session"] = json!("0s");
    })
    .expect_err("a fetch credential and zero session lifetime are invalid");
    let paths: Vec<_> = error.issues().iter().map(|issue| issue.path()).collect();
    assert!(paths.contains(&"storage.planner_auth.audience"));
    assert!(paths.contains(&"storage.planner_auth.allowed_service_accounts"));
    assert!(paths.contains(&"storage.planner_bbserv_max_session"));
}

#[test]
fn artifact_reader_is_optional_and_can_use_the_shared_service_audience() {
    let configured = load_sample(|_| {}).expect("load sample with an artifact reader");
    let reader = configured
        .storage
        .artifact_read_auth
        .expect("artifact reader");
    assert_eq!(reader.audience, configured.storage.service_auth.audience);

    let omitted = load_sample(|config| {
        config["storage"]
            .as_object_mut()
            .expect("storage mapping")
            .remove("artifact_read_auth");
    })
    .expect("load with artifact reader omitted");
    assert!(omitted.storage.artifact_read_auth.is_none());
}

#[test]
fn artifact_reader_accounts_must_not_have_other_cache_privileges() {
    for role in ["service_auth", "fetch_auth", "planner_auth"] {
        let error = load_sample(|config| {
            let storage = &mut config["storage"];
            storage["planner_auth"] = json!({
                "audience": "obsr.planner.service.v1",
                "allowed_service_accounts": ["system:serviceaccount:obsr:obsr-planner"],
            });
            storage["artifact_read_auth"]["allowed_service_accounts"] =
                storage[role]["allowed_service_accounts"].clone();
        })
        .expect_err("artifact reader account cannot share another role");
        assert_eq!(
            error.issues()[0].path(),
            "storage.artifact_read_auth.allowed_service_accounts",
            "{role}: {error}"
        );
    }
}

#[test]
fn artifact_reader_audience_must_differ_from_fetch_and_planner() {
    for audience in ["obsr-cache-fetch", "obsr.planner.service.v1"] {
        let error = load_sample(|config| {
            let storage = &mut config["storage"];
            storage["planner_auth"] = json!({
                "audience": "obsr.planner.service.v1",
                "allowed_service_accounts": ["system:serviceaccount:obsr:obsr-planner"],
            });
            storage["artifact_read_auth"]["audience"] = json!(audience);
        })
        .expect_err("artifact reader audience cannot match fetch or planner");
        assert_eq!(
            error.issues()[0].path(),
            "storage.artifact_read_auth.audience"
        );
    }
}

#[test]
fn rejects_a_zero_gc_interval_and_plaintext_url_for_a_tls_listener() {
    let error = load_sample(|config| {
        config["storage"]["internal_url"] = json!("http://cachestore.example.test:8443/");
        config["gc"] = json!({"interval": "0s"});
    })
    .expect_err("invalid cache listener and GC configuration");
    let paths: Vec<_> = error.issues().iter().map(|issue| issue.path()).collect();
    assert!(paths.contains(&"storage.internal_url"));
    assert!(paths.contains(&"gc.interval"));
}
