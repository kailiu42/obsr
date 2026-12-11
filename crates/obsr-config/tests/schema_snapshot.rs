use std::fs;
use std::path::Path;

use obsr_config::{Component, schema};
use serde_json::Value;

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
