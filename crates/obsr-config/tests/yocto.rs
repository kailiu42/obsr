use std::fs;

use obsr_config::components::SchedulerConfig;
use obsr_config::{Component, ConfigError, EnvSource, FileSource, LoadOptions, load, schema};
use obsr_model::types::Prp;
use serde_json::{Value, json};
use tempfile::tempdir;

fn scheduler() -> Value {
    json!({
        "database": {"url": "postgresql://obsr@db.example.test/obsr"},
        "redis": {"url": "redis://redis.example.test/"},
        "scheduler": {"arch": "x86_64", "solv_cache_dir": "/var/cache/obsr/solv"}
    })
}

fn yocto() -> Value {
    json!({
        "endpoint": "https://cache.example.test/",
        "kirkstone": executor('a', 1, "OE:Kirkstone"),
        "scarthgap": executor('b', 2, "OE:Scarthgap"),
        "autorev_overrides": {"My:Project/frozen": 0, "My:Project/fast": 30}
    })
}

fn executor(hex: char, snapshot: i64, project: &str) -> Value {
    json!({
        "digest": format!("sha256:{}", hex.to_string().repeat(64)),
        "core_project": project,
        "core_snapshot_id": snapshot,
        "core_commit": hex.to_string().repeat(40)
    })
}

fn load_config(config: &Value) -> Result<SchedulerConfig, ConfigError> {
    let dir = tempdir().expect("config directory");
    let path = dir.path().join("scheduler.yaml");
    fs::write(&path, config.to_string()).expect("write scheduler config");
    load(&LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::Vars(Default::default()),
        ..LoadOptions::default()
    })
}

#[test]
fn yocto_is_opt_in_and_accepts_a_zero_repository_interval() {
    let mut config = scheduler();
    assert!(load_config(&config).unwrap().scheduler.yocto.is_none());
    config["scheduler"]["yocto"] = yocto();
    let settings = load_config(&config)
        .expect("valid scheduler configuration")
        .scheduler
        .yocto
        .expect("Yocto configured");
    assert_eq!(settings.autorev_interval_secs, 900);
    assert!(settings.precise_overrides.is_empty());
    let frozen: Prp = "My:Project/frozen".parse().unwrap();
    let fast: Prp = "My:Project/fast".parse().unwrap();
    assert_eq!(settings.autorev_overrides[&frozen], 0);
    assert_eq!(settings.autorev_overrides[&fast], 30);
    assert_eq!(settings.kirkstone.digest.as_str(), "a".repeat(64));
    assert_eq!(settings.scarthgap.core_snapshot_id, 2);
}

#[test]
fn precise_overrides_are_opt_in_and_support_defaults_and_zero_limits() {
    let mut config = scheduler();
    let mut settings = yocto();
    settings["precise_overrides"] = json!({
        "My:Project/default": {},
        "My:Project/custom": {"max_roots": 4, "max_remaining": 6, "max_waves": 2},
        "My:Project/zero": {"max_roots": 0, "max_remaining": 0, "max_waves": 0}
    });
    config["scheduler"]["yocto"] = settings;
    let settings = load_config(&config).unwrap().scheduler.yocto.unwrap();
    let default: Prp = "My:Project/default".parse().unwrap();
    let custom: Prp = "My:Project/custom".parse().unwrap();
    let zero: Prp = "My:Project/zero".parse().unwrap();
    assert_eq!(settings.precise_overrides[&default].max_roots, 8);
    assert_eq!(settings.precise_overrides[&default].max_remaining, None);
    assert_eq!(settings.precise_overrides[&default].max_waves, 3);
    assert_eq!(settings.precise_overrides[&custom].max_roots, 4);
    assert_eq!(settings.precise_overrides[&custom].max_remaining, Some(6));
    assert_eq!(settings.precise_overrides[&custom].max_waves, 2);
    assert_eq!(settings.precise_overrides[&zero].max_roots, 0);
    assert_eq!(settings.precise_overrides[&zero].max_remaining, Some(0));
    assert_eq!(settings.precise_overrides[&zero].max_waves, 0);
    let omitted: Prp = "My:Project/omitted".parse().unwrap();
    assert!(!settings.precise_overrides.contains_key(&omitted));
    assert!(
        jsonschema::validator_for(&schema(Component::Scheduler))
            .unwrap()
            .is_valid(&config)
    );
}

#[test]
fn yocto_rejects_untrusted_origins_and_bad_executor_or_repository_pins() {
    let mut config = scheduler();
    for (pointer, invalid) in [
        (
            "/endpoint",
            json!("https://user:secret@cache.example.test/"),
        ),
        ("/endpoint", json!("http://cache.example.test/")),
        (
            "/endpoint",
            json!("https://cache.example.test/another-path/"),
        ),
        ("/token_file", json!("relative-token")),
        ("/ca_file", json!("relative-ca")),
        ("/kirkstone/digest", json!("a".repeat(64))),
        ("/scarthgap/core_commit", json!("main")),
        ("/scarthgap/core_snapshot_id", json!(0)),
        ("/autorev_overrides", json!({"missing-repository": 0})),
        ("/precise_overrides", json!({"missing-repository": {}})),
        (
            "/precise_overrides",
            json!({"My:Project/repo": {"max_waves": -1}}),
        ),
        (
            "/precise_overrides",
            json!({"My:Project/repo": {"enabled": false}}),
        ),
    ] {
        let mut settings = yocto();
        if let Some(field) = settings.pointer_mut(pointer) {
            *field = invalid;
        } else {
            settings[&pointer[1..]] = invalid;
        }
        config["scheduler"]["yocto"] = settings;
        assert!(load_config(&config).is_err(), "invalid {pointer}");
    }
}

#[test]
fn scheduler_schema_requires_both_complete_executor_profiles() {
    let validator =
        jsonschema::validator_for(&schema(Component::Scheduler)).expect("compile scheduler schema");
    let mut config = scheduler();
    assert!(validator.is_valid(&config));
    config["scheduler"]["yocto"] = yocto();
    assert!(validator.is_valid(&config));
    for release in ["kirkstone", "scarthgap"] {
        for field in ["digest", "core_project", "core_snapshot_id", "core_commit"] {
            config["scheduler"]["yocto"][release]
                .as_object_mut()
                .expect("executor profile")
                .remove(field);
            assert!(!validator.is_valid(&config), "missing {release}.{field}");
            config["scheduler"]["yocto"] = yocto();
        }
    }
}
