use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;

const LAYER: &str = "Acme:meta-base";
const APPEND_LAYER: &str = "Acme:meta-extra";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER_COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SIGNATURE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const RECIPE: &str = "recipes/test.bb";
const APPEND_A: &str = "recipes/10-test.bbappend";
const APPEND_B: &str = "recipes/20-test.bbappend";

fn context(targets: &[&str]) -> PlanContext {
    let snapshot = |files: &[&str]| LayerSnapshot {
        commit: COMMIT.parse().expect("fixture commit"),
        regular_files: files
            .iter()
            .map(|path| path.parse().expect("fixture path"))
            .collect(),
    };
    PlanContext {
        layers: [
            (
                LAYER.parse().expect("fixture layer"),
                snapshot(&[RECIPE, APPEND_A]),
            ),
            (
                APPEND_LAYER.parse().expect("fixture layer"),
                snapshot(&[APPEND_B]),
            ),
        ]
        .into_iter()
        .collect(),
        resolved_autorev: [("zlib".into(), COMMIT.parse().expect("fixture commit"))]
            .into_iter()
            .collect(),
        targets: targets.iter().map(|target| (*target).into()).collect(),
        ..PlanContext::default()
    }
}

fn unit(name: &str, pn: &str, deps: &[&str]) -> Value {
    json!({
        "unit": name,
        "pn": pn,
        "kind": "recipe",
        "layer": LAYER,
        "recipe_path": RECIPE,
        "signature": SIGNATURE,
        "dependencies": deps,
    })
}

fn report(units: Vec<Value>) -> Value {
    json!({"schema_version": 1, "units": units})
}

fn parse(report: &Value, context: &PlanContext) -> Result<ValidatedPlan, PlanError> {
    parse_plan(
        &serde_json::to_vec(report).expect("encode test report"),
        context,
    )
}

#[test]
fn rejects_invalid_download_constraints_without_echoing_runner_fields() {
    let requirement = |filename: &str, revisions: Value| json!({"filename": filename, "source_uri": "git://runner-secret", "revisions": revisions});
    let git = "git2_runner-secret.tar.gz";
    let rev = json!([{"revision": COMMIT}]);
    let mut with_checksum = requirement(git, rev.clone());
    with_checksum["sha256"] = json!(SIGNATURE);
    for invalid in [
        requirement(git, json!([])),
        with_checksum,
        requirement("nested/archive.tar.gz", rev.clone()),
        requirement("obsr-scm/runner-secret", json!([])),
        requirement(git, json!([{"revision": "runner-secret\n"}])),
        requirement(git, json!([{"revision": "a".repeat(129)}])),
        requirement(
            git,
            json!([{"revision": COMMIT, "branch": "bad..runner-secret"}]),
        ),
        requirement(git, json!([{"revision": COMMIT, "branch": "bad\tbranch"}])),
        requirement(git, json!([{"revision": COMMIT, "branch": "/bad"}])),
        requirement(git, json!([{"revision": COMMIT, "branch": "bad/"}])),
        requirement(
            git,
            json!([{"revision": COMMIT, "branch": "é".repeat(128)}]),
        ),
        requirement(git, json!(vec![json!({"revision": COMMIT}); 65])),
    ] {
        let mut app = unit("app", "app", &[]);
        app["downloads"] = json!([invalid]);
        let report = report(vec![app]);
        let error = parse(&report, &context(&["app"])).unwrap_err();
        assert_eq!(error, PlanError::Downloads);
        assert_eq!(
            error.to_string(),
            "plan contains invalid or incompatible download requirements"
        );
        assert_eq!(
            parse_installed_graph(
                &serde_json::to_vec(&report).expect("encode plan"),
                &PlanLimits::default()
            )
            .unwrap_err(),
            PlanError::Downloads
        );
    }
}

#[test]
fn rejects_mixed_revisioned_and_plain_downloads_for_one_native_path() {
    let mut app = unit("app", "app", &["lib"]);
    let mut lib = unit("lib", "lib", &[]);
    app["downloads"] = json!([{
        "filename": "repo.tar.gz", "source_uri": "hg://example.org/repo",
        "revisions": [{"revision": COMMIT}]
    }]);
    lib["downloads"] = json!([{"filename": "repo.tar.gz", "source_uri": "hg://example.org/repo"}]);
    assert_eq!(
        parse(&report(vec![app, lib]), &context(&["app"])).unwrap_err(),
        PlanError::Downloads
    );
}

#[test]
fn installed_plan_rebuilds_edges_without_forging_source_context() {
    let mut dependent = unit("app", "app", &["lib"]);
    dependent["reason"] = json!({
        "direct": [],
        "origin": {"kind": "layer_commit", "layer": LAYER, "commit": OTHER_COMMIT},
    });
    let mut wire = report(vec![dependent, unit("lib", "lib", &[])]);
    let ctx = context(&["app"]);
    let bytes = serde_json::to_vec(&wire).expect("encode test report");
    assert_eq!(
        parse_plan(&bytes, &ctx).unwrap_err(),
        PlanError::UnknownRevision
    );
    let graph = parse_installed_graph(&bytes, &ctx.limits).expect("installed graph");
    let order: Vec<_> = graph.topological().map(|unit| unit.unit.as_str()).collect();
    assert_eq!(order, ["lib", "app"]);

    wire["units"][1]["dependencies"] = json!(["app"]);
    let bytes = serde_json::to_vec(&wire).expect("encode cyclic plan");
    assert_eq!(
        parse_installed_graph(&bytes, &ctx.limits).unwrap_err(),
        PlanError::DependencyCycle
    );
}

#[test]
fn deterministic_topological_order_and_unchanged_append_order() {
    let mut image = unit("image:debug", "image-debug", &["zlib", "base"]);
    image["appends"] = json!([
        {"layer": APPEND_LAYER, "path": APPEND_B},
        {"layer": LAYER, "path": APPEND_A}
    ]);
    image["reason"] = json!({
        "direct": [{"kind": "dependency", "unit": "base"}],
        "root_unit": "core",
        "origin": {"kind": "layer_commit", "layer": LAYER, "commit": COMMIT},
    });
    let base = unit("base", "base", &["core"]);
    let core = unit("core", "core", &[]);
    let zlib = unit("zlib", "zlib", &[]);
    let context = context(&["image:debug", "image-debug:do_build", "missing"]);
    for units in [
        vec![image.clone(), zlib.clone(), base.clone(), core.clone()],
        vec![core, base, zlib, image],
    ] {
        let mut wire = report(units);
        wire["skipped_targets"] = json!({"missing": {"kind": "missing_target"}});
        let plan = parse(&wire, &context).expect("accept target closure");
        let order: Vec<_> = plan.topological().map(|unit| unit.unit.as_str()).collect();
        assert_eq!(order, ["core", "base", "zlib", "image:debug"]);
        let name = "image:debug".parse().expect("fixture unit name");
        let paths: Vec<_> = plan
            .unit(&name)
            .expect("image unit")
            .appends
            .iter()
            .map(|append| append.path.as_str())
            .collect();
        assert_eq!(paths, [APPEND_B, APPEND_A]);
        assert_eq!(
            plan.targets()["image-debug:do_build"],
            TargetResolution::Unit(name.clone())
        );
        assert_eq!(plan.targets()["image:debug"], TargetResolution::Unit(name));
        assert_eq!(
            plan.targets()["missing"],
            TargetResolution::Skipped(YoctoSkipReason::MissingTarget)
        );
    }
}

#[test]
fn duplicate_keys_are_rejected_after_json_unescaping() {
    let context = context(&["image"]);
    let bytes = br#"{"schema_version":1,"units":[],"skipped_targets":{
        "image":{"kind":"missing_target"},"\u0069mage":{"kind":"missing_target"}
    }}"#;
    assert_eq!(
        parse_plan(bytes, &context).err(),
        Some(PlanError::DuplicateKey)
    );
}

#[test]
fn limits_accept_boundaries_and_reject_the_first_excess_entry() {
    let wire = report(vec![
        unit("image", "image", &["zlib"]),
        unit("zlib", "zlib", &["core"]),
        unit("core", "core", &[]),
    ]);
    let bytes = serde_json::to_vec(&wire).expect("encode test report");
    let mut context = context(&["image"]);
    context.limits = PlanLimits {
        max_bytes: bytes.len(),
        max_string_bytes: SIGNATURE.len(),
        max_collection_entries: 7,
        max_units: 3,
        max_edges: 2,
    };
    parse_plan(&bytes, &context).expect("accept exact limits");
    let at_limit = context.limits;
    for (limits, expected) in [
        (
            PlanLimits {
                max_bytes: bytes.len() - 1,
                ..at_limit
            },
            PlanError::ByteLimit,
        ),
        (
            PlanLimits {
                max_string_bytes: SIGNATURE.len() - 1,
                ..at_limit
            },
            PlanError::StringLimit,
        ),
        (
            PlanLimits {
                max_collection_entries: 6,
                ..at_limit
            },
            PlanError::CollectionLimit,
        ),
        (
            PlanLimits {
                max_units: 2,
                ..at_limit
            },
            PlanError::UnitLimit,
        ),
        (
            PlanLimits {
                max_edges: 1,
                ..at_limit
            },
            PlanError::EdgeLimit,
        ),
    ] {
        context.limits = limits;
        assert_eq!(parse_plan(&bytes, &context).err(), Some(expected));
    }
}

#[test]
fn escaped_keys_cannot_bypass_edge_budget_or_leak_diagnostics() {
    let mut context = context(&["image"]);
    context.limits.max_edges = 0;
    let wire = br#"{"schema_version":1,"u\u006eits":[{"\u0064ependencies":["https://private:password@example.test"]}]}"#;
    assert_eq!(parse_plan(wire, &context).err(), Some(PlanError::EdgeLimit));
    let secret = "https://private:password@example.test";
    let mut invalid = unit("image", "image", &[]);
    invalid["downloads"] =
        json!([{"filename": "download", "source_uri": secret, "sha256": secret}]);
    let error = parse(&report(vec![invalid]), &context).expect_err("reject invalid checksum");
    assert_eq!(error, PlanError::InvalidDocument);
    assert!(!format!("{error:?} {error}").contains(secret));
    let mut valid = unit("image", "image", &[]);
    valid["downloads"] = json!([{"filename": "download", "source_uri": secret}]);
    let parsed = parse(&report(vec![valid]), &context).expect("valid download requirement");
    assert!(!format!("{parsed:?}").contains(secret));
}

#[test]
fn strings_are_bounded_by_decoded_utf8_bytes() {
    let mut context = context(&["image"]);
    let wire = format!(
        r#"{{"schema_version":1,"units":[],"skipped_targets":{{"image":{{"kind":"excluded","details":"{}"}}}}}}"#,
        r"\uD83D\uDE00".repeat(4)
    );
    context.limits.max_string_bytes = 16;
    let plan = parse_plan(wire.as_bytes(), &context).expect("accept decoded string at limit");
    assert_eq!(
        plan.targets()["image"],
        TargetResolution::Skipped(YoctoSkipReason::Excluded {
            details: "😀".repeat(4),
        })
    );
    context.limits.max_string_bytes = 15;
    assert_eq!(
        parse_plan(wire.as_bytes(), &context).err(),
        Some(PlanError::StringLimit)
    );
}

#[test]
fn bounds_nested_collections_and_rejects_positional_unit_records() {
    let mut context = context(&["image"]);
    context.limits.max_collection_entries = 7;
    let mut image = unit("image", "image", &[]);
    image
        .as_object_mut()
        .expect("unit object")
        .remove("dependencies");
    image["missing_sstate"] = json!([
        "do_fetch",
        "do_unpack",
        "do_patch",
        "do_configure",
        "do_compile",
        "do_install",
        "do_package",
        "do_packagedata"
    ]);
    assert_eq!(
        parse(&report(vec![image]), &context).err(),
        Some(PlanError::CollectionLimit)
    );

    context.limits.max_collection_entries = 16;
    let positional = json!({
        "schema_version": 1,
        "units": [["image", "image", "recipe", LAYER, RECIPE, [], SIGNATURE, [], [], [], null, null]]
    });
    assert_eq!(
        parse(&positional, &context).err(),
        Some(PlanError::InvalidJson)
    );
}

#[test]
fn target_coverage_distinguishes_aliases_skip_claims_and_unreachable_units() {
    let wire = report(vec![unit("linux-acme", "linux-acme", &[])]);
    let mut ctx = context(&["virtual/kernel:do_build"]);
    assert_eq!(parse(&wire, &ctx).err(), Some(PlanError::UncoveredTarget));
    ctx.target_overrides.insert(
        "virtual/kernel:do_build".into(),
        "linux-acme".parse().expect("fixture provider"),
    );
    assert_eq!(
        parse(&wire, &ctx).expect("resolve trusted alias").targets()["virtual/kernel:do_build"],
        TargetResolution::Unit("linux-acme".parse().expect("fixture provider"))
    );
    let mut skip_conflict = wire.clone();
    skip_conflict["skipped_targets"] =
        json!({"virtual/kernel:do_build": {"kind":"missing_target"}});
    assert_eq!(
        parse(&skip_conflict, &ctx).err(),
        Some(PlanError::ConflictingTarget)
    );
    assert_eq!(
        parse(&skip_conflict, &context(&["linux-acme"])).err(),
        Some(PlanError::UnknownSkippedTarget)
    );

    let mut unrelated = wire;
    unrelated["units"]
        .as_array_mut()
        .expect("report units array")
        .push(unit("unused", "unused", &[]));
    assert_eq!(
        parse(&unrelated, &ctx).err(),
        Some(PlanError::UnreachableUnit)
    );
}

#[test]
fn duplicate_target_matches_and_invalid_skip_reasons_are_rejected() {
    let mut target = unit("image", "image", &["image:native"]);
    let variant = unit("image:native", "image", &[]);
    let context = context(&["image"]);
    assert_eq!(
        parse(&report(vec![target.clone(), variant]), &context).err(),
        Some(PlanError::AmbiguousTarget)
    );
    target["dependencies"] = json!([]);
    target["skip_reason"] = json!({"kind":"missing_target"});
    assert_eq!(
        parse(&report(vec![target.clone()]), &context).err(),
        Some(PlanError::InvalidSkipReason)
    );
    target["skip_reason"] = json!({"kind":"missing_provider", "provider":" "});
    assert_eq!(
        parse(&report(vec![target.clone()]), &context).err(),
        Some(PlanError::InvalidSkipReason)
    );
    target["skip_reason"] = json!({"kind":"missing_provider", "provider":"virtual/kernel"});
    let plan =
        parse(&report(vec![target]), &context).expect("skipped unit covers configured target");
    assert_eq!(
        plan.targets()["image"],
        TargetResolution::Skipped(YoctoSkipReason::MissingProvider {
            provider: "virtual/kernel".into(),
        })
    );
}

#[test]
fn references_must_match_the_authorized_source_and_immediate_dependencies() {
    const REMOVED_RECIPE: &str = "recipes/removed.bb";
    const REMOVED_APPEND: &str = "recipes/removed.bbappend";

    let mut source = unit("image", "image", &["bridge"]);
    source["reason"] = json!({
        "direct": [{"kind": "dependency", "unit": "bridge"}],
        "root_unit": "zlib",
        "origin": {"kind": "autorev", "pn": "zlib", "revision": COMMIT},
    });
    let bridge = unit("bridge", "bridge", &["zlib"]);
    let zlib = unit("zlib", "zlib", &[]);
    let mut context = context(&["image"]);
    context.removed_files.insert(
        LAYER.parse().expect("fixture layer"),
        BTreeSet::from([
            REMOVED_RECIPE.parse().expect("fixture recipe path"),
            REMOVED_APPEND.parse().expect("fixture append path"),
        ]),
    );
    let wire = report(vec![source, bridge, zlib]);
    parse(&wire, &context).expect("accept pinned revision and transitive root");
    for (field, value, expected) in [
        (
            "recipe_path",
            json!(REMOVED_RECIPE),
            PlanError::InvalidRecipe,
        ),
        ("recipe_path", json!(APPEND_A), PlanError::InvalidRecipe),
        (
            "appends",
            json!([{"layer": LAYER, "path": REMOVED_APPEND}]),
            PlanError::InvalidAppend,
        ),
        (
            "appends",
            json!([{"layer": LAYER, "path": APPEND_B}]),
            PlanError::InvalidAppend,
        ),
        (
            "appends",
            json!([{"layer": LAYER, "path": RECIPE}]),
            PlanError::InvalidAppend,
        ),
        (
            "reason",
            json!({"direct": [], "origin": {"kind": "autorev", "pn": "zlib", "revision": OTHER_COMMIT}}),
            PlanError::UnknownRevision,
        ),
        (
            "reason",
            json!({"direct": [], "origin": {"kind": "layer_commit", "layer": LAYER, "commit": OTHER_COMMIT}}),
            PlanError::UnknownRevision,
        ),
        (
            "reason",
            json!({"direct": [{"kind": "dependency", "unit": "zlib"}]}),
            PlanError::InvalidDirectCause,
        ),
        (
            "reason",
            json!({"direct": [{"kind": "file", "layer": "Acme:foreign", "path": RECIPE}]}),
            PlanError::InvalidDirectCause,
        ),
        (
            "reason",
            json!({"direct": [], "root_unit": "absent"}),
            PlanError::InvalidRoot,
        ),
    ] {
        let mut broken = wire.clone();
        broken["units"][0][field] = value;
        assert_eq!(parse(&broken, &context).err(), Some(expected), "{field}");
    }
    let mut broken = wire;
    broken["units"][1]["reason"] = json!({"direct":[],"root_unit":"image"});
    assert_eq!(parse(&broken, &context).err(), Some(PlanError::InvalidRoot));
}

#[test]
fn file_attribution_requires_a_current_file_or_a_recorded_removal_in_the_same_layer() {
    const REMOVED: &str = "recipes/removed.inc";
    const UNKNOWN_LAYER: &str = "Acme:removed-layer";

    let attributed = |layer: &str, path: &str| {
        let mut image = unit("image", "image", &[]);
        image["reason"] = json!({
            "direct": [{"kind": "file", "layer": layer, "path": path}],
        });
        report(vec![image])
    };
    let mut context = context(&["image"]);
    parse(&attributed(APPEND_LAYER, APPEND_B), &context).expect("accept current regular file");

    let removed = attributed(LAYER, REMOVED);
    assert_eq!(
        parse(&removed, &context).err(),
        Some(PlanError::InvalidDirectCause)
    );
    for layer in [LAYER, UNKNOWN_LAYER] {
        context.removed_files.insert(
            layer.parse().expect("fixture layer"),
            BTreeSet::from([REMOVED.parse().expect("fixture path")]),
        );
    }
    parse(&removed, &context).expect("accept recorded removal from a current layer");
    for layer in [APPEND_LAYER, UNKNOWN_LAYER] {
        assert_eq!(
            parse(&attributed(layer, REMOVED), &context).err(),
            Some(PlanError::InvalidDirectCause),
            "{layer}"
        );
    }
}

#[test]
fn an_append_is_not_a_standalone_build_unit() {
    let mut recipe = unit("app", "app", &[]);
    recipe["kind"] = json!("append");
    assert_eq!(
        parse(&report(vec![recipe]), &context(&["app"])).err(),
        Some(PlanError::InvalidUnit)
    );
}

#[test]
fn rejects_duplicate_units_bad_edges_and_cycles() {
    let context = context(&["image"]);
    let root = unit("image", "image", &["zlib"]);
    let leaf = unit("zlib", "zlib", &[]);
    let cyclic = unit("zlib", "zlib", &["image"]);
    for (units, error) in [
        (
            vec![root.clone(), leaf.clone(), leaf.clone()],
            PlanError::DuplicateUnit,
        ),
        (vec![root.clone()], PlanError::UnknownDependency),
        (vec![root, cyclic], PlanError::DependencyCycle),
        (
            vec![unit("image", "image", &["zlib", "zlib"]), leaf],
            PlanError::DuplicateDependency,
        ),
        (
            vec![unit("image", "image", &["image"])],
            PlanError::DependencyCycle,
        ),
    ] {
        assert_eq!(parse(&report(units), &context).err(), Some(error));
    }
}

#[test]
fn checks_transitive_attribution_for_more_than_one_batch_of_roots() {
    let names: Vec<_> = (0..70).map(|i| format!("unit-{i}")).collect();
    let mut units: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            if index == 0 {
                unit(name, name, &[])
            } else {
                let mut item = unit(name, name, &[&names[index - 1]]);
                if index > 1 {
                    item["reason"] = json!({"direct": [], "root_unit": names[index - 2]});
                }
                item
            }
        })
        .collect();
    units.reverse();
    let ctx = context(&[&names[69]]);
    let mut wire = report(units);
    let plan = parse(&wire, &ctx).expect("accept transitive roots across batches");
    let sorted: Vec<_> = plan.topological().map(|unit| unit.unit.as_str()).collect();
    assert_eq!(sorted, names);
    wire["units"][4]["reason"]["root_unit"] = json!("unit-69");
    assert_eq!(parse(&wire, &ctx).err(), Some(PlanError::InvalidRoot));
}

proptest! {
    #[test]
    fn arbitrary_bytes_obey_the_outer_budget_without_panicking(
        bytes in prop::collection::vec(any::<u8>(), 0..4096),
        max_bytes in 0..4096usize,
    ) {
        let mut context = context(&["image"]);
        context.limits.max_bytes = max_bytes;
        let result = parse_plan(&bytes, &context);
        prop_assert_eq!(matches!(result, Err(PlanError::ByteLimit)), bytes.len() > max_bytes);
    }

    #[test]
    fn arbitrary_additional_dag_edges_preserve_topological_order(
        edges in prop::collection::btree_set((0..12usize, 0..12usize), 0..80)
    ) {
        let names: Vec<_> = (0..12).map(|index| format!("unit-{index}")).collect();
        let mut units = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let mut deps: Vec<_> = edges.iter()
                .filter(|&&(from, to)| from == index && to < index)
                .map(|&(_, to)| names[to].as_str())
                .collect();
            if index > 0 && !deps.contains(&names[index - 1].as_str()) {
                deps.push(&names[index - 1]);
            }
            units.push(unit(name, name, &deps));
        }
        units.reverse();
        let plan = parse(&report(units), &context(&[&names[11]])).expect("generated target closure");
        let sorted: Vec<_> = plan.topological().map(|unit| unit.unit.as_str()).collect();
        prop_assert_eq!(sorted, names);
    }
}
