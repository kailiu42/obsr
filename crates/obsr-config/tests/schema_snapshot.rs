use std::fs;
use std::path::Path;

use obsr_config::{Component, schema};
use obsr_model::types::Arch;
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
fn api_schema_mcp_section_is_optional_but_requires_all_listener_settings() {
    let validator = jsonschema::validator_for(&schema(Component::Api)).expect("compile API schema");
    let mut sample: Value =
        serde_saphyr::from_str(include_str!("../samples/api.yaml")).expect("parse API sample");
    assert!(sample.get("mcp").is_none(), "sample leaves MCP disabled");
    assert!(validator.is_valid(&sample));

    let listener = json!({
        "listen": "[::1]:8443",
        "cert_file": "/tls/server.crt",
        "key_file": "/tls/server.key",
        "client_ca_file": "/tls/workload-ca.crt",
        "resource": "https://mcp.example.test:8443/",
    });
    sample["mcp"] = listener.clone();
    assert!(validator.is_valid(&sample));

    for key in [
        "listen",
        "cert_file",
        "key_file",
        "client_ca_file",
        "resource",
    ] {
        sample["mcp"]
            .as_object_mut()
            .expect("listener mapping")
            .remove(key);
        assert!(!validator.is_valid(&sample), "missing {key}");
        sample["mcp"][key] = listener[key].clone();
    }
    for key in ["cert_file", "key_file", "client_ca_file"] {
        sample["mcp"][key] = json!("");
        assert!(!validator.is_valid(&sample), "empty {key}");
        sample["mcp"][key] = listener[key].clone();
    }
    for resource in ["http://mcp.example.test", "https://mcp.example.test/./"] {
        sample["mcp"]["resource"] = json!(resource);
        assert!(!validator.is_valid(&sample), "invalid origin {resource}");
    }
    sample["mcp"]["resource"] = listener["resource"].clone();
    sample["mcp"]["cursor_keys_file"] = json!("/secrets/mcp-cursor-keys");
    assert!(validator.is_valid(&sample), "cursor key file path");
    sample["mcp"]["cursor_keys_file"] = json!(["not", "a", "path"]);
    assert!(
        !validator.is_valid(&sample),
        "cursor keys cannot be a sequence"
    );
    sample["mcp"]["cursor_keys_file"] = json!(null);
    assert!(validator.is_valid(&sample), "cursor key file is optional");
    sample["mcp"]["cursor_keys"] = json!("inline-cursor-key-fixture");
    assert!(
        !validator.is_valid(&sample),
        "inline cursor key is not a setting"
    );
    sample["mcp"]
        .as_object_mut()
        .expect("listener mapping")
        .remove("cursor_keys");
    sample["mcp"]["issuer"] = json!("https://other.example.test");
    assert!(!validator.is_valid(&sample), "unknown MCP field");
}

#[test]
fn api_schema_allows_partial_owner_search_limits_but_rejects_invalid_fields() {
    let validator = jsonschema::validator_for(&schema(Component::Api)).expect("compile API schema");
    let mut sample: Value =
        serde_saphyr::from_str(include_str!("../samples/api.yaml")).expect("parse API sample");
    sample["api"]
        .as_object_mut()
        .expect("API settings")
        .remove("owner_search")
        .expect("sample owner search limits");
    assert!(validator.is_valid(&sample));
    sample["api"]["owner_search"] = json!({"max_projects": 5});
    assert!(validator.is_valid(&sample));

    for invalid in [json!({"max_fact_rows": 0}), json!({"max_rows": 1})] {
        sample["api"]["owner_search"] = invalid;
        assert!(!validator.is_valid(&sample), "{}", sample["api"]);
    }
}

#[test]
fn srcstore_schema_allows_partial_layer_limits_but_rejects_invalid_fields() {
    let validator =
        jsonschema::validator_for(&schema(Component::Srcstore)).expect("compile srcstore schema");
    let options = serde_saphyr::options! { strict_booleans: true };
    let mut sample: Value =
        serde_saphyr::from_str_with_options(include_str!("../samples/srcstore.yaml"), options)
            .expect("parse srcstore sample");
    assert!(validator.is_valid(&sample), "sample without layer limits");

    sample["layers"] = json!({"max_files": 1});
    assert!(validator.is_valid(&sample), "partial layer limits");
    for invalid in [
        json!({"max_files": 0}),
        json!({"max_total_bytes": 0}),
        json!({"max_file_bytes": 0}),
        json!({"max_unknown": 1}),
    ] {
        sample["layers"] = invalid;
        assert!(!validator.is_valid(&sample), "{}", sample["layers"]);
    }
}

#[test]
fn srcstore_schema_allows_optional_scmsync_limits_and_rejects_invalid_fields() {
    let validator =
        jsonschema::validator_for(&schema(Component::Srcstore)).expect("compile srcstore schema");
    let options = serde_saphyr::options! { strict_booleans: true };
    let mut sample: Value =
        serde_saphyr::from_str_with_options(include_str!("../samples/srcstore.yaml"), options)
            .expect("parse srcstore sample");
    assert!(validator.is_valid(&sample), "sample without scmsync limits");

    for valid in [json!({}), json!({"max_packages": 50})] {
        sample["scmsync"] = valid;
        assert!(validator.is_valid(&sample), "{}", sample["scmsync"]);
    }
    for invalid in [json!({"max_packages": 0}), json!({"max_unknown": 1})] {
        sample["scmsync"] = invalid;
        assert!(!validator.is_valid(&sample), "{}", sample["scmsync"]);
    }
}

#[test]
fn dispatcher_schema_checks_sizing_settings() {
    let validator = jsonschema::validator_for(&schema(Component::Dispatcher))
        .expect("compile dispatcher schema");
    let options = serde_saphyr::options! { strict_booleans: true };
    let mut sample: Value =
        serde_saphyr::from_str_with_options(include_str!("../samples/dispatcher.yaml"), options)
            .expect("parse dispatcher sample");
    assert!(validator.is_valid(&sample));
    sample["dispatcher"]["sizing"] = json!({
        "params": {"Nested": [1.5, "7", false, null, {"extra": true}]},
        "pools": {"canary": {"mode": "enforce", "enforce": ["memory", "disk", "jobs"]}},
    });
    assert!(validator.is_valid(&sample));
    for invalid in [
        json!({"telemetry_retention_days": 0}),
        json!({"telemetry_retention_days": 2147483648_u64}),
        json!({"params": null}),
        json!({"params": [1, 2]}),
        json!({"params": "text"}),
        json!({"pools": {"canary": {"mode": "enforcing"}}}),
        json!({"pools": {"canary": {"mode": "enforce", "enforce": ["cpu"]}}}),
        json!({"pools": {"canary": {"mode": "enforce", "enforce": ["memory", "memory"]}}}),
        json!({"pools": {"canary": {"mode": "shadow", "typo": true}}}),
    ] {
        sample["dispatcher"]["sizing"] = invalid;
        assert!(
            !validator.is_valid(&sample),
            "{}",
            sample["dispatcher"]["sizing"]
        );
    }
}

#[test]
fn yocto_concurrency_caps_require_positive_values() {
    let validator = jsonschema::validator_for(&schema(Component::Dispatcher))
        .expect("compile dispatcher schema");
    let mut sample: Value = serde_saphyr::from_str_with_options(
        include_str!("../samples/dispatcher.yaml"),
        serde_saphyr::options! { strict_booleans: true },
    )
    .expect("parse dispatcher sample");
    for (caps, valid) in [
        (json!({ "overrides": { "sdk": 2 } }), true),
        (json!({ "default": 0 }), false),
        (json!({ "overrides": { "sdk": 0 } }), false),
    ] {
        sample["dispatcher"]["yocto"]["domain_concurrency"] = caps;
        assert_eq!(validator.is_valid(&sample), valid);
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
        for name in expected.keys() {
            assert!(fields.contains_key(name), "missing signer field {name}");
        }
        for field in ["token_review", "cache_ttl"] {
            assert_eq!(auth["properties"][field], shared["properties"][field]);
        }
    }
}

#[test]
fn scheduler_buildinfo_schema_is_optional_and_rejects_unknown_fields() {
    let scheduler = schema(Component::Scheduler);
    let audience = &scheduler["$defs"]["BuildInfoAuthConfig"]["properties"]["audience"];
    assert_eq!(audience["default"], "obsr-buildinfo");
    assert_eq!(
        audience["not"]["enum"],
        json!(["obsr-storage", "obsr-signer"])
    );
    let concurrency = &scheduler["$defs"]["BuildInfoServerConfig"]["properties"]["max_concurrency"];
    assert_eq!(concurrency["default"], 2);
    assert_eq!(concurrency["minimum"], 1);

    let validator = jsonschema::validator_for(&scheduler).expect("compile scheduler schema");
    let mut sample: Value = serde_saphyr::from_str(include_str!("../samples/scheduler.yaml"))
        .expect("parse scheduler sample");
    assert!(
        validator.is_valid(&sample),
        "scheduler sample with buildinfo"
    );

    let mut buildinfo = sample["scheduler"]
        .as_object_mut()
        .expect("scheduler settings object")
        .remove("buildinfo")
        .expect("scheduler sample includes buildinfo");
    assert!(
        validator.is_valid(&sample),
        "scheduler sample without buildinfo"
    );

    buildinfo
        .as_object_mut()
        .expect("scheduler buildinfo object")
        .insert("token_path".to_owned(), json!("/tmp/token"));
    sample["scheduler"]["buildinfo"] = buildinfo;
    assert!(
        !validator.is_valid(&sample),
        "unknown scheduler buildinfo field"
    );
}

#[test]
fn api_buildinfo_schema_is_optional_but_endpoints_must_not_be_empty() {
    let api = schema(Component::Api);
    let endpoints = &api["$defs"]["BuildInfoClientConfig"]["properties"]["endpoints"];
    assert_eq!(endpoints["minProperties"], 1);

    let validator = jsonschema::validator_for(&api).expect("compile API schema");
    let mut sample: Value =
        serde_saphyr::from_str(include_str!("../samples/api.yaml")).expect("parse API sample");
    let original_endpoints = std::mem::take(
        sample["buildinfo"]["endpoints"]
            .as_object_mut()
            .expect("API sample includes buildinfo endpoints"),
    );
    assert!(
        !validator.is_valid(&sample),
        "empty API buildinfo endpoints"
    );

    sample["buildinfo"]["endpoints"] = Value::Object(original_endpoints);
    assert!(validator.is_valid(&sample), "API sample with buildinfo");

    sample["buildinfo"]["token_file"] = json!("/tmp/token");
    assert!(!validator.is_valid(&sample), "unknown API buildinfo field");

    sample
        .as_object_mut()
        .expect("API sample object")
        .remove("buildinfo");
    assert!(validator.is_valid(&sample), "API sample without buildinfo");
}

#[test]
fn buildinfo_endpoint_names_follow_arch_rules() {
    let api = schema(Component::Api);
    let names = &api["$defs"]["BuildInfoClientConfig"]["properties"]["endpoints"]["propertyNames"];
    assert!(
        names["pattern"].is_string(),
        "endpoint names have an arch pattern"
    );
    assert_eq!(names["maxLength"], 200);
    assert_eq!(names["not"]["const"], "0");
    let validator = jsonschema::validator_for(names).expect("compile endpoint name schema");

    let longest_ascii = "a".repeat(200);
    let too_long_ascii = "a".repeat(201);
    let longest_multibyte = "é".repeat(100);
    for arch in [
        "x86_64",
        "aarch64_ilp32",
        "PPC64LE",
        "arm-v7",
        "arch-+=,%{}@#~^",
        "架构🐧",
        "\u{80}",
        &longest_ascii,
        &longest_multibyte,
        "",
        "0",
        "x86.64",
        "x86:64",
        "x86/64",
        "a b",
        "x86_64\n",
        "x86_64\x7f",
        &too_long_ascii,
    ] {
        let arch_accepts = Arch::try_from(arch).is_ok();
        // JSON Schema counts characters, whereas Arch bounds the UTF-8 byte length.
        if arch_accepts || arch.is_ascii() {
            assert_eq!(
                validator.is_valid(&json!(arch)),
                arch_accepts,
                "arch {arch:?}"
            );
        }
    }
}

#[test]
fn buildinfo_and_storage_share_the_token_review_contract() {
    let scheduler = schema(Component::Scheduler);
    let auth = &scheduler["$defs"]["BuildInfoAuthConfig"];
    for component in [Component::Srcstore, Component::Repostore] {
        let storage = schema(component);
        let shared = &storage["$defs"]["ServiceAuthConfig"];
        assert_eq!(
            auth["required"], shared["required"],
            "{component} required fields"
        );
        for field in ["token_review", "cache_ttl"] {
            assert_eq!(
                auth["properties"][field], shared["properties"][field],
                "{component} {field}",
            );
        }
        assert_eq!(
            scheduler["$defs"]["TokenReviewConfig"], storage["$defs"]["TokenReviewConfig"],
            "{component} token review definition",
        );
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
