use std::fs;
use std::path::Path;

use obsr_config::{Component, schema};
use serde_json::{Value, json};

#[test]
fn api_schema_signer_section_is_optional() {
    let schema = schema(Component::Api);
    assert!(
        !schema["required"]
            .as_array()
            .expect("required fields")
            .contains(&json!("signer"))
    );
    assert_eq!(
        schema["$defs"]["SignerClientConfig"]["required"],
        json!(["endpoint"])
    );
    let validator = jsonschema::validator_for(&schema).expect("compile API schema");
    let mut sample: Value =
        serde_saphyr::from_str(include_str!("../samples/api.yaml")).expect("parse API sample");
    assert!(validator.is_valid(&sample));
    let mut signer = sample
        .as_object_mut()
        .expect("API settings")
        .remove("signer")
        .expect("sample signer");
    assert!(validator.is_valid(&sample));
    sample["signer"] = json!({});
    assert!(!validator.is_valid(&sample));
    signer["token_file"] = json!("/token");
    sample["signer"] = signer;
    assert!(!validator.is_valid(&sample));
}

#[test]
fn dispatcher_schema_allows_empty_but_not_invalid_secure_sandboxes() {
    let schema = schema(Component::Dispatcher);
    let list = &schema["$defs"]["DispatcherSettings"]["properties"]["secure_sandboxes"];
    assert_eq!(list["default"], json!(["kvm", "xen", "zvm"]));
    assert_eq!(list["uniqueItems"], true);
    assert!(list["items"]["pattern"].is_string());
    let validator = jsonschema::validator_for(list).expect("compile sandbox list schema");
    assert!(validator.is_valid(&json!([])));
    assert!(validator.is_valid(&json!(["kvm"])));
    for invalid in [
        json!(["kvm", "kvm"]),
        json!([""]),
        json!(["KVM"]),
        json!([1]),
    ] {
        assert!(!validator.is_valid(&invalid), "{invalid}");
    }
}

#[test]
fn publisher_schema_requires_positive_concurrency() {
    let publisher = schema(Component::Publisher);
    let concurrency = &publisher["$defs"]["PublisherSettings"]["properties"]["max_concurrency"];
    assert_eq!(concurrency["minimum"], 1);
    let validator = jsonschema::validator_for(&publisher).expect("compile publisher schema");
    let mut sample: Value = serde_saphyr::from_str(include_str!("../samples/publisher.yaml"))
        .expect("parse publisher sample");
    assert!(validator.is_valid(&sample));
    sample["publisher"]["max_concurrency"] = json!(0);
    assert!(!validator.is_valid(&sample));
}

#[test]
fn signer_audience_excludes_storage_tokens() {
    let signer = schema(Component::Signer);
    let audience = &signer["$defs"]["SignerAuthConfig"]["properties"]["audience"];
    assert_eq!(audience["default"], "obsr-signer");
    assert_eq!(audience["not"]["const"], "obsr-storage");
    let validator = jsonschema::validator_for(&signer).expect("compile signer schema");
    let mut sample: Value = serde_saphyr::from_str(include_str!("../samples/signer.yaml"))
        .expect("parse signer sample");
    assert!(validator.is_valid(&sample));
    sample["signer"]["service_auth"]["audience"] = json!("obsr-storage");
    assert!(!validator.is_valid(&sample));
}

#[test]
fn signer_and_storage_share_the_token_review_contract() {
    let signer = schema(Component::Signer);
    let auth = &signer["$defs"]["SignerAuthConfig"];
    for component in [Component::Srcstore, Component::Repostore] {
        let storage = schema(component);
        let shared = &storage["$defs"]["ServiceAuthConfig"];
        assert_eq!(shared["properties"]["audience"]["default"], "obsr-storage");
        assert_eq!(auth["required"], shared["required"]);
        let fields = auth["properties"].as_object().expect("signer properties");
        let expected = shared["properties"]
            .as_object()
            .expect("storage properties");
        assert_eq!(fields.len(), expected.len());
        for name in expected.keys() {
            assert!(fields.contains_key(name), "missing signer field {name}");
        }
        for field in ["token_review", "cache_ttl"] {
            assert_eq!(auth["properties"][field], shared["properties"][field]);
        }
    }
}

#[test]
fn exported_schemas_match_the_checked_in_snapshots() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
    for component in Component::ALL {
        let path = dir.join(format!("{component}.schema.json"));
        let bytes = fs::read(&path)
            .unwrap_or_else(|err| panic!("read schema snapshot {}: {err}", path.display()));
        let expected: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|err| panic!("parse schema snapshot {}: {err}", path.display()));
        assert_eq!(
            schema(component),
            expected,
            "{component} schema changed; regenerate with \
             `obsr-admin config schema --out-dir crates/obsr-config/schemas`",
        );
    }
}
