use std::fs;
use std::path::Path;

use obsr_config::{Component, schema};
use serde_json::{Value, json};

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
