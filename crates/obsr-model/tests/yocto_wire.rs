use obsr_model::yocto::{
    YoctoBuildOutput, YoctoChangeOrigin, YoctoDirectCause, YoctoFetchOutput, YoctoJobMode,
    YoctoJobSpec, YoctoJobSpecError, YoctoPlanOutput, YoctoResolveOutput, YoctoSkipReason,
    YoctoUnitStatus,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, from_value, json, to_value};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const SIGNATURE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn legacy_job_spec_reencodes_identically_but_is_not_assignable() {
    let wire = r#"{"version":1,"plan_id":17,"mode":"batch"}"#;
    let spec: YoctoJobSpec = serde_json::from_str(wire).expect("old spec decodes");
    assert_eq!(serde_json::to_string(&spec).expect("encode old spec"), wire);
    assert_eq!(spec.validate(), Err(YoctoJobSpecError::Execution));
}

fn dispatch_spec_wire() -> Value {
    json!({
        "version": 1, "plan_id": 17, "mode": "batch",
        "execution": {
            "release": "scarthgap",
            "executor_image": format!("sha256:{SIGNATURE}"),
            "context_digest": SIGNATURE,
            "bitbake": {"project": "home:bitbake", "snapshot_id": 8, "commit": COMMIT},
            "core_project": null,
            "layers": [
                {"project": "home:meta", "snapshot_id": 9, "commit": COMMIT,
                 "subdir": "meta-foo", "mount": "first"},
                {"project": "home:product", "snapshot_id": 10, "commit": COMMIT,
                 "subdir": null, "mount": "second"}
            ],
            "machine": "qemux86-64",
            "distro": "poky",
            "local_conf": "# sensitive literal",
            "targets": ["virtual/kernel", "core-image-minimal:do_populate_sdk"],
            "revisions": {"zlib": COMMIT},
            "domain_chain": [4, 1]
        },
        "inputs": [{"domain": 1, "kind": "sstate", "path": "zlib/cache.tgz", "sha256": SIGNATURE}],
        "ignore_sstate": ["zlib"]
    })
}

#[test]
fn pins_dispatch_inputs_without_logging_local_conf_or_persisting_routes() {
    let wire = dispatch_spec_wire();
    let spec: YoctoJobSpec = from_value(wire.clone()).expect("decode execution spec");
    spec.validate().expect("valid dispatch inputs");
    let debug = format!("{spec:?}");
    assert!(debug.contains("<redacted 19 bytes>"));
    assert!(!debug.contains("sensitive literal"));
    assert_eq!(to_value(spec).expect("encode execution spec"), wire);
    let mut with_route = wire;
    with_route["execution"]["layers"][0]["storage_url"] = json!("https://storage.example/");
    assert!(from_value::<YoctoJobSpec>(with_route).is_err());
}

#[test]
fn validates_yocto_dispatch_boundaries() {
    for (field, value, expected) in [
        ("targets", json!([]), YoctoJobSpecError::Targets),
        (
            "targets",
            json!(vec!["zlib"; 257]),
            YoctoJobSpecError::Targets,
        ),
        (
            "local_conf",
            json!("é".repeat(32_769)),
            YoctoJobSpecError::LocalConf,
        ),
        ("domain_chain", json!([]), YoctoJobSpecError::DomainChain),
        (
            "domain_chain",
            json!([4, 0]),
            YoctoJobSpecError::DomainChain,
        ),
        (
            "executor_image",
            json!(format!("sha256:{}", "A".repeat(64))),
            YoctoJobSpecError::ExecutorImage,
        ),
    ] {
        let mut wire = dispatch_spec_wire();
        wire["execution"][field] = value;
        assert_eq!(
            from_value::<YoctoJobSpec>(wire)
                .expect("decodes")
                .validate(),
            Err(expected)
        );
    }
    let mut wire = dispatch_spec_wire();
    wire["execution"]["targets"] = json!(vec!["zlib"; 256]);
    wire["execution"]["local_conf"] = json!("é".repeat(32_768));
    from_value::<YoctoJobSpec>(wire.clone())
        .expect("decodes")
        .validate()
        .expect("valid limits");
    wire["inputs"][0]["domain"] = json!(2);
    assert_eq!(
        from_value::<YoctoJobSpec>(wire)
            .expect("decodes")
            .validate(),
        Err(YoctoJobSpecError::Input)
    );
}

#[test]
fn resolves_recipe_revisions_and_reports_fetches() {
    let resolve_wire = json!({"schema_version": 1, "revisions": {"hello-native": COMMIT}});
    let resolved: YoctoResolveOutput =
        from_value(resolve_wire.clone()).expect("decode resolve report");
    assert_eq!(resolved.revisions["hello-native"].as_str(), COMMIT);
    assert_eq!(
        to_value(resolved).expect("encode resolve report"),
        resolve_wire
    );

    let fetch_wire = json!({
        "schema_version": 1,
        "downloads": [{
            "filename": "uninative/checksum/x86_64.tar.xz",
            "sha256": SIGNATURE,
            "size": 256,
            "source_uri": "https://upstream.example/hello.tar.gz"
        }]
    });
    let fetched: YoctoFetchOutput = from_value(fetch_wire.clone()).expect("decode fetch report");
    assert_eq!(
        fetched.downloads[0].filename.as_str(),
        "uninative/checksum/x86_64.tar.xz"
    );
    assert_eq!(fetched.downloads[0].sha256.as_str(), SIGNATURE);
    assert_eq!(to_value(fetched).expect("encode fetch report"), fetch_wire);
}

#[test]
fn plan_preserves_flavored_units_dependencies_and_change_attribution() {
    let wire = json!({
        "schema_version": 1,
        "units": [{
            "unit": "hello:native",
            "pn": "hello-native",
            "kind": "recipe",
            "layer": "Acme:meta-base",
            "recipe_path": "recipes/hello/hello.bb",
            "appends": [
                {"layer": "Acme:meta-base", "path": "recipes/hello/hello.bbappend"},
                {"layer": "Acme:meta-extra", "path": "recipes/hello/hello.bbappend"}
            ],
            "signature": SIGNATURE,
            "dependencies": ["zlib:native"],
            "missing_sstate": ["do_compile"],
            "downloads": [{
                "filename": "uninative/checksum/x86_64.tar.xz",
                "source_uri": "https://upstream.example/hello.tar.gz",
                "sha256": SIGNATURE
            }],
            "reason": {
                "direct": [{"kind": "dependency", "unit": "zlib:native"}],
                "root_unit": "zlib:native",
                "origin": {"kind": "layer_commit", "layer": "Acme:meta-base", "commit": COMMIT}
            }
        }, {
            "unit": "zlib:native",
            "pn": "zlib-native",
            "kind": "recipe",
            "layer": "Acme:meta-base",
            "recipe_path": "recipes/zlib/zlib.bb",
            "signature": SIGNATURE
        }],
        "skipped_targets": {"missing-image": {"kind": "missing_target"}}
    });
    let plan: YoctoPlanOutput = from_value(wire.clone()).expect("decode plan report");
    let unit = &plan.units[0];
    assert_eq!(unit.unit.as_str(), "hello:native");
    assert_eq!(
        unit.dependencies.as_slice(),
        std::slice::from_ref(&plan.units[1].unit)
    );
    assert_eq!(unit.appends[1].layer.as_str(), "Acme:meta-extra");
    let cause = unit.reason.as_ref().expect("unit change attribution");
    assert!(matches!(
        cause.direct.as_slice(),
        [YoctoDirectCause::Dependency { unit }] if unit.as_str() == "zlib:native"
    ));
    assert!(matches!(
        &cause.origin,
        Some(YoctoChangeOrigin::LayerCommit { commit, .. }) if commit.as_str() == COMMIT
    ));
    assert_eq!(
        plan.skipped_targets["missing-image"],
        YoctoSkipReason::MissingTarget
    );
    assert_eq!(to_value(plan).expect("encode plan report"), wire);
}

#[test]
fn batch_job_reports_success_failure_and_blocking_independently() {
    let spec_wire = json!({"version": 1, "plan_id": 17, "mode": "batch"});
    let spec: YoctoJobSpec = from_value(spec_wire.clone()).expect("decode job spec");
    assert_eq!(spec.plan_id, 17);
    assert_eq!(spec.mode, YoctoJobMode::Batch);
    assert_eq!(to_value(spec).expect("encode job spec"), spec_wire);

    let wire = json!({
        "schema_version": 1,
        "units": [
            {
                "unit": "zlib:native",
                "status": {"code": "succeeded", "actual_signature": SIGNATURE}
            },
            {"unit": "hello", "status": {"code": "failed", "details": "compile failed"}},
            {"unit": "test-image", "status": {"code": "blocked", "dependency": "hello"}}
        ],
        "artifacts": [{
            "unit": "zlib:native",
            "path": "deploy/license.manifest",
            "sha256": SIGNATURE,
            "size": 256
        }]
    });
    let built: YoctoBuildOutput = from_value(wire.clone()).expect("decode build report");
    assert!(matches!(
        &built.units[0].status,
        YoctoUnitStatus::Succeeded { actual_signature } if actual_signature.as_str() == SIGNATURE
    ));
    assert!(matches!(
        &built.units[1].status,
        YoctoUnitStatus::Failed { details: Some(details), .. } if details == "compile failed"
    ));
    assert!(matches!(
        &built.units[2].status,
        YoctoUnitStatus::Blocked { dependency } if dependency == &built.units[1].unit
    ));
    assert_eq!(built.artifacts[0].unit, built.units[0].unit);
    assert_eq!(to_value(built).expect("encode build report"), wire);
}

#[test]
fn all_documents_require_numeric_schema_version_one() {
    fn assert_version<T: DeserializeOwned>(mut document: Value, key: &str) {
        assert!(from_value::<T>(document.clone()).is_ok());
        for unsupported in [json!(0), json!(2), json!("1")] {
            document[key] = unsupported.clone();
            assert!(
                from_value::<T>(document.clone()).is_err(),
                "{unsupported} was accepted as the version of {document}"
            );
        }
        document.as_object_mut().expect("JSON object").remove(key);
        assert!(from_value::<T>(document).is_err());
    }

    assert_version::<YoctoResolveOutput>(
        json!({"schema_version": 1, "revisions": {}}),
        "schema_version",
    );
    assert_version::<YoctoPlanOutput>(json!({"schema_version": 1, "units": []}), "schema_version");
    assert_version::<YoctoFetchOutput>(
        json!({"schema_version": 1, "downloads": []}),
        "schema_version",
    );
    assert_version::<YoctoJobSpec>(
        json!({"version": 1, "plan_id": 17, "mode": "precise"}),
        "version",
    );
    assert_version::<YoctoBuildOutput>(json!({"schema_version": 1, "units": []}), "schema_version");
}

#[test]
fn runner_reports_cannot_assign_trust_domains_or_source_privacy() {
    assert!(
        from_value::<YoctoPlanOutput>(json!({
            "schema_version": 1, "units": [], "domain_id": 17
        }))
        .is_err()
    );
    for field in ["domain_id", "private"] {
        let mut download = json!({
            "filename": "hello.tar.gz",
            "sha256": SIGNATURE,
            "size": 256,
            "source_uri": "https://upstream.example/hello.tar.gz"
        });
        download[field] = if field == "domain_id" {
            json!(17)
        } else {
            json!(false)
        };
        assert!(
            from_value::<YoctoFetchOutput>(json!({
                "schema_version": 1, "downloads": [download]
            }))
            .is_err(),
            "runner unexpectedly assigned {field}"
        );
    }
}

#[test]
fn plan_rejects_paths_outside_layer_trees() {
    let mut unit = json!({
        "unit": "hello",
        "pn": "hello",
        "kind": "recipe",
        "layer": "Acme:meta-base",
        "recipe_path": "../hello.bb",
        "signature": SIGNATURE
    });
    assert!(
        from_value::<YoctoPlanOutput>(json!({
            "schema_version": 1, "units": [&unit]
        }))
        .is_err()
    );
    unit["recipe_path"] = json!("recipes/hello.bb");
    unit["appends"] = json!([{"layer": "Acme:meta-base", "path": "/etc/hello.bbappend"}]);
    assert!(
        from_value::<YoctoPlanOutput>(json!({
            "schema_version": 1, "units": [unit]
        }))
        .is_err()
    );
}

#[test]
fn result_requires_signature_on_success_and_dependency_on_blocked() {
    for code in ["succeeded", "blocked"] {
        assert!(
            from_value::<YoctoBuildOutput>(json!({
                "schema_version": 1,
                "units": [{"unit": "hello", "status": {"code": code}}]
            }))
            .is_err(),
            "accepted incomplete {code} report"
        );
    }
}
