use obsr_config::{Component, components::PesignPolicy, schema};
use serde_json::json;

#[test]
fn policy_matches_only_the_exact_project_and_full_package_name() {
    let default = PesignPolicy::default();
    assert!(!default.allows("Secure:Boot", "kernel:efi"));

    let policy: PesignPolicy = serde_json::from_value(json!({
        "allowed_packages": [
            {"project": "Secure:Boot", "package": "kernel:efi"},
            {"project": "Secure:Boot", "package": "shim"}
        ]
    }))
    .expect("exact pairs are valid");
    assert!(policy.allows("Secure:Boot", "kernel:efi"));
    assert!(policy.allows("Secure:Boot", "shim"));
    for (project, package) in [
        ("secure:Boot", "kernel:efi"),
        ("Secure", "kernel:efi"),
        ("Secure:Boot:Sub", "kernel:efi"),
        ("Secure:Boot", "kernel"),
        ("Secure:Boot", "kernel:EFI"),
        ("Secure:Boot", "kernel:other"),
        ("Secure:Boot", "shim:efi"),
    ] {
        assert!(!policy.allows(project, package), "{project}/{package}");
    }
}

#[test]
fn deserialization_and_exported_schema_reject_nonexact_package_rules() {
    let dispatcher = schema(Component::Dispatcher);
    let mut policy_schema = dispatcher["$defs"]["PesignPolicy"].clone();
    policy_schema["$defs"] = dispatcher["$defs"].clone();
    let validator = jsonschema::validator_for(&policy_schema).expect("compile pesign schema");
    let exact = json!({"project": "Secure:Boot", "package": "kernel:efi"});
    for packages in [
        json!([exact, exact]),
        json!([{"project": "*", "package": "kernel"}]),
        json!([{"project": "Secure::Boot", "package": "kernel"}]),
        json!([{"project": "Secure:Boot", "package": "kernel:*"}]),
        json!([{"project": "Secure:Boot", "package": "kernel:"}]),
        json!([{"project": "Secure:Boot", "package": "kernel:efi:debug"}]),
        json!([{"project": "", "package": "kernel"}]),
        json!([{"project": "Secure:Boot", "package": ""}]),
        json!([{"project": "Secure:Boot"}]),
        json!([{"project": "Secure:Boot", "package": "kernel", "flavor": "efi"}]),
        json!({"project": "Secure:Boot", "package": "kernel"}),
    ] {
        let config = json!({"allowed_packages": packages});
        assert!(!validator.is_valid(&config), "{config}");
        assert!(
            serde_json::from_value::<PesignPolicy>(config).is_err(),
            "{packages}",
        );
    }
    assert!(validator.is_valid(&json!({"allowed_packages": [exact]})));
}
