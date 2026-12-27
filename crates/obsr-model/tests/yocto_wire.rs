use obsr_model::yocto::{
    YoctoBuildOutput, YoctoChangeOrigin, YoctoDirectCause, YoctoFetchOutput, YoctoJobMode,
    YoctoJobSpec, YoctoJobSpecError, YoctoPlanOutput, YoctoResolveOutput, YoctoSkipReason,
    YoctoUnitStatus, download_mirror_path, download_object_path_is_valid,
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
    wire["execution"]["targets"] =
        json!((0..256).map(|i| format!("image-{i}")).collect::<Vec<_>>());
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
fn validates_execution_tokens_mounts_and_ignore_sstate() {
    use YoctoJobSpecError::{Distro, IgnoreSstate, LayerMount, Machine, Target};

    let reject = |path: &str, value: Value, error| {
        let mut wire = dispatch_spec_wire();
        *wire.pointer_mut(path).expect("field exists in spec") = value;
        assert_eq!(
            from_value::<YoctoJobSpec>(wire)
                .expect("decodes")
                .validate(),
            Err(error),
            "field {path}"
        );
    };

    for mount in [
        "",
        ".",
        "..",
        "a/b",
        "-m",
        "m\n",
        &"m".repeat(256),
        "second",
    ] {
        reject("/execution/layers/0/mount", json!(mount), LayerMount);
    }
    for (path, error) in [
        ("/execution/machine", Machine),
        ("/execution/distro", Distro),
    ] {
        for token in ["", "qemu:arm", ".poky", "pöký", "\tpoky", &"d".repeat(256)] {
            reject(path, json!(token), error);
        }
    }
    for target in ["", "/x", "meta/../x", "x/", "a b", "x\n", &"t".repeat(256)] {
        reject("/execution/targets", json!([target]), Target);
    }
    reject("/execution/targets", json!(["zlib", "zlib"]), Target);
    for pn in ["", "virtual/kernel", "zlib\n", &"z".repeat(256)] {
        reject("/ignore_sstate", json!([pn]), IgnoreSstate);
    }
    reject("/ignore_sstate", json!(["zlib", "zlib"]), IgnoreSstate);

    let pns = (0..=4096)
        .map(|i| format!("recipe-{i}"))
        .collect::<Vec<_>>();
    reject("/ignore_sstate", json!(pns), IgnoreSstate);

    let mut wire = dispatch_spec_wire();
    wire["execution"]["layers"][0]["mount"] = json!("m".repeat(255));
    wire["execution"]["layers"][1]["mount"] = json!(SIGNATURE);
    wire["execution"]["machine"] = json!("_machine+v1.0");
    wire["execution"]["distro"] = json!("+distro");
    wire["execution"]["targets"] = json!([
        "virtual/kernel",
        "core-image-minimal:do_populate_sdk",
        "mc:sdk/firmware",
        "t".repeat(255)
    ]);
    wire["ignore_sstate"] = json!(&pns[..4096]);
    from_value::<YoctoJobSpec>(wire.clone())
        .expect("decodes")
        .validate()
        .expect("valid execution identifiers and PN limit");

    wire["ignore_sstate"] = json!([]);
    from_value::<YoctoJobSpec>(wire)
        .expect("decodes")
        .validate()
        .expect("empty ignore_sstate is valid");
}

#[test]
fn allows_only_one_pinned_download_per_native_destination() {
    let fixture = scm_fixture();
    let first = fixture["object_path"].as_str().expect("object path");
    let second = format!(
        "obsr-scm/{}/{}",
        "f".repeat(64),
        fixture["filename"].as_str().expect("filename")
    );
    let download = |domain, path: &str| json!({"domain": domain, "kind": "download", "path": path, "sha256": SIGNATURE});
    let mut wire = dispatch_spec_wire();
    wire["inputs"] = json!([
        download(1, first),
        download(4, "uninative/checksum/xz.tar.xz")
    ]);
    from_value::<YoctoJobSpec>(wire.clone())
        .expect("decode distinct objects")
        .validate()
        .expect("distinct mirror paths");
    for path in [
        second.as_str(),
        "obsr-scm/not-a-digest/x.tar.gz",
        "git2_other.tar.gz",
    ] {
        wire["inputs"][1] = download(4, path);
        assert_eq!(
            from_value::<YoctoJobSpec>(wire.clone())
                .expect("decode job")
                .validate(),
            Err(YoctoJobSpecError::DownloadInput)
        );
    }
}

fn scm_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../obsr-yocto/tests/fixtures/scm-mirror-v1.json"
    ))
    .expect("SCM mirror vector")
}

#[test]
fn derives_the_scm_key_from_the_active_plan_union() {
    let fixture = scm_fixture();
    let filename = fixture["filename"].as_str().expect("filename");
    let revision = &fixture["revisions"];
    let unit = |name, revisions: Value| {
        json!({
            "unit": name, "pn": name, "kind": "recipe", "layer": "Acme:meta",
            "recipe_path": "recipes/test.bb", "signature": SIGNATURE,
            "downloads": [{
                "filename": filename, "source_uri": "git://example.org/repo",
                "revisions": revisions
            }]
        })
    };
    let mut skipped = unit("skipped", json!([{"revision": "ignored"}]));
    skipped["skip_reason"] = json!({"kind": "excluded", "details": "Skipped"});
    let wire = json!({"schema_version": 1, "units": [
        unit("first", json!([revision[0]])),
        unit("second", json!([revision[1], revision[0]])),
        skipped
    ]});
    let mut plan: YoctoPlanOutput = from_value(wire.clone()).expect("decode plan");
    assert_eq!(
        to_value(&plan).expect("encode plan")["units"][1]["downloads"],
        wire["units"][1]["downloads"]
    );
    let objects = plan.download_objects().expect("derive key");
    let native_path = filename.parse().expect("native path");
    let object = &objects[&native_path];
    assert_eq!(
        object.object_path.as_str(),
        fixture["object_path"].as_str().expect("object path")
    );
    assert_eq!(object.sha256, None);
    assert_eq!(download_mirror_path(&object.object_path), Ok(filename));
    plan.units.reverse();
    plan.units[1].downloads[0].revisions.reverse();
    assert_eq!(plan.download_objects().expect("reordered plan"), objects);
    plan.units[1].downloads[0].revisions[0].branch = Some("next".to_owned());
    assert_ne!(
        plan.download_objects().expect("new branch constraint"),
        objects
    );
}

#[test]
fn download_paths_keep_legacy_non_scm_names_and_reserve_the_scm_namespace() {
    let path = "uninative/checksum/archive.tar.xz";
    assert_eq!(
        download_mirror_path(&path.parse().expect("native path")),
        Ok(path)
    );
    for path in [
        "git2_example.org.repo.tar.gz".to_owned(),
        "obsr-scm".to_owned(),
        "obsr-scm/short/filename".to_owned(),
        format!("obsr-scm/{}/filename", "A".repeat(64)),
        format!("obsr-scm/{}/sub/filename", "a".repeat(64)),
        format!("obsr-scm/{}/../filename", "a".repeat(64)),
    ] {
        assert!(!download_object_path_is_valid(&path), "{path}");
    }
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
