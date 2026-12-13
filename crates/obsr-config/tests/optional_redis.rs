use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use obsr_config::components::{PublisherConfig, RepostoreConfig, SignerConfig, SrcstoreConfig};
use obsr_config::sections::RedisConfig;
use obsr_config::{
    Component, ConfigError, EnvSource, FileSource, LoadOptions, check, load, schema,
};
use serde_json::{Value, json};

type LoadRedis = fn(&LoadOptions) -> Result<Option<RedisConfig>, ConfigError>;

const CASES: [(Component, LoadRedis); 4] = [
    (Component::Srcstore, |opts| {
        load::<SrcstoreConfig>(opts).map(|config| config.redis)
    }),
    (Component::Repostore, |opts| {
        load::<RepostoreConfig>(opts).map(|config| config.redis)
    }),
    (Component::Publisher, |opts| {
        load::<PublisherConfig>(opts).map(|config| config.redis)
    }),
    (Component::Signer, |opts| {
        load::<SignerConfig>(opts).map(|config| config.redis)
    }),
];

const FILE_URL: &str = "redis://valkey.example.test:6379";
const ENV_URL: &str = "redis://env-valkey.example.test:6380";

fn sample_without_redis(component: Component, mount: &Path) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("samples")
        .join(format!("{component}.yaml"));
    let yaml =
        fs::read_to_string(path).unwrap_or_else(|err| panic!("read {component} sample: {err}"));
    let options = serde_saphyr::options! { strict_booleans: true };
    let mut sample: Value = serde_saphyr::from_str_with_options(&yaml, options)
        .unwrap_or_else(|err| panic!("parse {component} sample: {err}"));
    sample
        .as_object_mut()
        .expect("sample must be a mapping")
        .remove("redis");

    for (pointer, name) in [
        ("/database/password_file", "database-password"),
        ("/signer/key_backend/kek_file", "signer-kek"),
    ] {
        if let Some(value) = sample.pointer_mut(pointer) {
            let path = mount.join(name);
            fs::write(&path, "sample-test-only\n").expect("mount sample secret");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("set sample secret permissions");
            *value = json!(path);
        }
    }
    sample
}

fn write_sample(path: &Path, sample: &Value) {
    // JSON is valid YAML and preserves the parsed sample's scalar types.
    let file = File::create(path).expect("create staged sample");
    serde_json::to_writer(file, sample).expect("write staged sample");
}

#[test]
fn daemon_samples_load_with_optional_redis_from_file_or_env() {
    for (component, load_redis) in CASES {
        let dir = tempfile::tempdir().expect("create sample directory");
        let root = dir.path().canonicalize().expect("resolve sample directory");
        let path = root.join(format!("{component}.yaml"));
        let mut sample = sample_without_redis(component, &root);
        let mut options = LoadOptions {
            file: FileSource::Path(path.clone()),
            env: EnvSource::None,
            ..LoadOptions::default()
        };

        write_sample(&path, &sample);
        check(component, &options)
            .unwrap_or_else(|err| panic!("check {component} without redis: {err}"));
        let redis = load_redis(&options)
            .unwrap_or_else(|err| panic!("load {component} without redis: {err}"));
        assert!(redis.is_none(), "{component} should not default to Redis");

        options.env = EnvSource::Vars(vec![("OBSR__REDIS__URL".into(), ENV_URL.into())]);
        let redis = load_redis(&options)
            .unwrap_or_else(|err| panic!("load {component} with env-only redis: {err}"))
            .unwrap_or_else(|| panic!("{component} should load redis from the env layer"));
        assert_eq!(redis.url.as_str(), ENV_URL, "{component} env-only redis");

        options.env = EnvSource::None;
        sample["redis"] = json!({ "url": FILE_URL });
        write_sample(&path, &sample);
        let redis = load_redis(&options)
            .unwrap_or_else(|err| panic!("load {component} with redis: {err}"))
            .unwrap_or_else(|| panic!("{component} should load redis from the file layer"));
        assert_eq!(redis.url.as_str(), FILE_URL, "{component} file redis");

        sample["redis"]["url"] = json!("http://valkey");
        write_sample(&path, &sample);
        let error =
            load_redis(&options).expect_err("a non-Redis URL must fail configuration validation");
        let [issue] = error.issues() else {
            panic!("{component}: expected one issue at redis.url, got {error}");
        };
        assert_eq!(issue.path(), "redis.url", "{component}: {error}");
    }
}

#[test]
fn daemon_schemas_describe_optional_and_nullable_redis() {
    for (component, _) in CASES {
        let schema = schema(component);
        let required = schema["required"]
            .as_array()
            .unwrap_or_else(|| panic!("{component} schema should list required fields"));
        assert!(
            !required.iter().any(|field| field == "redis"),
            "{component} schema must not require redis"
        );

        let redis = &schema["properties"]["redis"];
        let variants = redis["anyOf"]
            .as_array()
            .unwrap_or_else(|| panic!("{component} redis schema should have anyOf: {redis}"));
        assert!(
            variants.len() == 2
                && variants.contains(&json!({ "$ref": "#/$defs/RedisConfig" }))
                && variants.contains(&json!({ "type": "null" })),
            "{component} schema must accept RedisConfig or null: {redis}"
        );
    }
}
