use proptest::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};

use super::*;
use crate::plan::{LayerSnapshot, PlanContext, parse_plan};

const SIGNATURE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OLD_SIGNATURE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const COMMIT: &str = "1111111111111111111111111111111111111111";
const REVISION: &str = "2222222222222222222222222222222222222222";
const LAYER: &str = "Acme:Layer";
const RECIPE_PATH: &str = "recipes/input.bb";

fn plan(units: &[Value], targets: &[&str]) -> ValidatedPlan {
    let context = PlanContext {
        layers: BTreeMap::from([(
            LAYER.parse().expect("fixture layer name"),
            LayerSnapshot {
                commit: COMMIT.parse().expect("fixture layer revision"),
                regular_files: BTreeSet::from([RECIPE_PATH.parse().expect("fixture recipe path")]),
            },
        )]),
        targets: targets.iter().map(|target| (*target).to_owned()).collect(),
        resolved_autorev: BTreeMap::from([(
            "root-a".to_owned(),
            REVISION.parse().expect("fixture AUTOREV revision"),
        )]),
        ..PlanContext::default()
    };
    let bytes =
        serde_json::to_vec(&json!({ "schema_version": 1, "units": units })).expect("encode plan");
    parse_plan(&bytes, &context).expect("valid fixture plan")
}

fn unit(name: &str, kind: &str, dependencies: &[&str]) -> Value {
    json!({
        "unit": name,
        "pn": name.split_once(':').map_or(name, |(pn, _)| pn),
        "kind": kind,
        "layer": LAYER,
        "recipe_path": RECIPE_PATH,
        "signature": SIGNATURE,
        "dependencies": dependencies,
    })
}

fn name(value: &str) -> MultibuildName {
    value.parse().expect("fixture unit name")
}

fn signature(value: &str) -> Sha256 {
    value.parse().expect("fixture SHA-256")
}

fn names<'a>(units: &[&'a MultibuildName]) -> Vec<&'a str> {
    units.iter().map(|unit| unit.as_str()).collect()
}

#[derive(Deserialize)]
struct SignatureVector {
    pairs: Vec<(String, String)>,
    canonical_json: String,
    sha256: Sha256,
}

#[test]
fn shared_signature_vector_matches_exact_json_bytes_and_digest() {
    let vector: SignatureVector =
        serde_json::from_str(include_str!("../../tests/fixtures/signature-v1.json"))
            .expect("read shared v1 vector");
    let pairs: Vec<_> = vector
        .pairs
        .iter()
        .map(|(task, unihash)| (task.as_str(), unihash.as_str()))
        .collect();
    let mut bytes = Vec::new();
    write_canonical(&mut bytes, &pairs).expect("serialize canonical bytes");
    assert_eq!(bytes, vector.canonical_json.as_bytes());
    assert_eq!(canonical_signature(&pairs), vector.sha256);
    assert_eq!(compare_task_data(&vector.sha256, Some(&pairs)), Some(true));
    assert_eq!(compare_task_data(&vector.sha256, Some(&[])), Some(false));
    assert_eq!(compare_task_data(&vector.sha256, None), None);
}

#[test]
fn holds_are_signature_specific_transitive_and_only_forced_for_the_requested_flavor() {
    let native = name("lib:native");
    let base = name("lib");
    let mut base_unit = unit("lib", "recipe", &[]);
    base_unit["missing_sstate"] = json!(["do_compile"]);
    let plan = plan(
        &[
            unit("image", "image", &["bridge"]),
            unit("sdk", "sdk", &["lib"]),
            unit("bridge", "recipe", &["lib:native"]),
            unit("lib:native", "recipe", &[]),
            base_unit,
        ],
        &["image", "sdk"],
    );
    let mut history = BTreeMap::from([
        (
            native.clone(),
            History {
                last_success: Some(signature(SIGNATURE)),
                failed: Some(signature(SIGNATURE)),
                ..History::default()
            },
        ),
        (
            name("bridge"),
            History {
                actual_success: Some(signature(SIGNATURE)),
                ..History::default()
            },
        ),
        (
            base.clone(),
            History {
                last_success: Some(signature(SIGNATURE)),
                failed: Some(signature(OLD_SIGNATURE)),
                ..History::default()
            },
        ),
    ]);

    let impact = analyze(&plan, &history, &BTreeSet::new());
    assert_eq!(names(impact.changed()), ["sdk"]);
    assert_eq!(names(impact.changed_targets()), ["sdk"]);
    assert_eq!(impact.state(&native), Some(UnitImpact::Held));
    assert_eq!(impact.state(&name("bridge")), Some(UnitImpact::Blocked));
    assert_eq!(impact.state(&name("image")), Some(UnitImpact::Blocked));
    assert_eq!(impact.state(&base), Some(UnitImpact::Unchanged));

    let image = name("image");
    let blocked_force = analyze(&plan, &history, &BTreeSet::from([image.clone()]));
    assert_eq!(blocked_force.state(&image), Some(UnitImpact::Blocked));
    assert!(!blocked_force.is_forced(&image));

    let forced = analyze(&plan, &history, &BTreeSet::from([native.clone()]));
    assert!(forced.is_forced(&native));
    assert!(!forced.is_forced(&base));
    assert_eq!(forced.state(&name("bridge")), Some(UnitImpact::Unchanged));
    assert_eq!(forced.state(&name("image")), Some(UnitImpact::Changed));
    assert_eq!(
        plan.unit(&native)
            .expect("native fixture unit")
            .signature
            .as_str(),
        SIGNATURE
    );
    assert!(forced.roots().is_empty());

    history.insert(
        native.clone(),
        History {
            last_success: Some(signature(OLD_SIGNATURE)),
            failed: Some(signature(OLD_SIGNATURE)),
            ..History::default()
        },
    );
    let changed = analyze(&plan, &history, &BTreeSet::new());
    assert_eq!(changed.state(&native), Some(UnitImpact::Changed));
    assert_eq!(changed.state(&name("image")), Some(UnitImpact::Changed));
    assert!(!changed.is_forced(&native));
}

#[test]
fn skipped_unit_stays_unschedulable_when_forced() {
    let mut skipped = unit("image", "image", &[]);
    skipped["skip_reason"] = json!({ "kind": "excluded", "details": "machine mismatch" });
    let plan = plan(&[skipped], &["image"]);
    let image = name("image");
    let impact = analyze(&plan, &BTreeMap::new(), &BTreeSet::from([image.clone()]));
    assert_eq!(impact.state(&image), Some(UnitImpact::Skipped));
    assert!(impact.changed().is_empty());
    assert!(!impact.is_forced(&image));
}

fn dependency(value: &str) -> Value {
    json!({ "kind": "dependency", "unit": value })
}

#[test]
fn follows_diamond_attribution_and_keeps_all_roots_in_stable_order() {
    let layer_origin = json!({ "kind": "layer_commit", "layer": LAYER, "commit": COMMIT });
    let mut root_a = unit("root-a", "recipe", &[]);
    root_a["reason"] = json!({
        "direct": [],
        "origin": { "kind": "autorev", "pn": "root-a", "revision": REVISION },
    });
    let mut root_z = unit("root-z", "recipe", &[]);
    root_z["reason"] = json!({
        "direct": [{ "kind": "file", "layer": LAYER, "path": RECIPE_PATH }],
    });
    let mut left = unit("left", "recipe", &["root-z", "root-a"]);
    left["reason"] = json!({
        "direct": [dependency("root-z"), dependency("root-a")],
        "root_unit": "root-z",
        "origin": layer_origin,
    });
    let mut right = unit("right", "recipe", &["root-a"]);
    right["reason"] = json!({ "direct": [dependency("root-a")] });
    let mut ambiguous = unit("ambiguous", "recipe", &[]);
    ambiguous["reason"] = json!({ "direct": [], "origin": layer_origin });
    let mut image = unit("image", "image", &["left", "right", "ambiguous"]);
    image["reason"] =
        json!({ "direct": [dependency("right"), dependency("left"), dependency("ambiguous")] });

    let plan = plan(&[image, left, root_z, ambiguous, right, root_a], &["image"]);
    let impact = analyze(&plan, &BTreeMap::new(), &BTreeSet::new());
    assert_eq!(
        names(impact.changed()),
        ["ambiguous", "root-a", "right", "root-z", "left", "image"]
    );
    assert_eq!(names(impact.changed_targets()), ["image"]);
    assert_eq!(names(impact.roots()), ["root-a", "root-z"]);
    let reason = impact.reason(&name("image")).expect("image attribution");
    assert!(matches!(
        reason.direct,
        [
            YoctoDirectCause::Dependency { unit: right },
            YoctoDirectCause::Dependency { unit: left },
            YoctoDirectCause::Dependency { unit: ambiguous },
        ] if right.as_str() == "right"
            && left.as_str() == "left"
            && ambiguous.as_str() == "ambiguous"
    ));
    let mut roots = reason.roots.into_iter();
    assert!(matches!(
        roots.next(),
        Some((unit, Some(YoctoChangeOrigin::Autorev { pn, revision })))
            if unit.as_str() == "root-a" && pn == "root-a" && revision.as_str() == REVISION
    ));
    assert!(matches!(
        roots.next(),
        Some((unit, Some(YoctoChangeOrigin::LayerCommit { layer, commit })))
            if unit.as_str() == "root-z" && layer.as_str() == LAYER && commit.as_str() == COMMIT
    ));
    assert_eq!(roots.next(), None);
}

#[test]
fn verified_layer_self_attribution_is_kept_for_an_image_but_not_counted_as_a_precise_root() {
    let mut image = unit("image", "image", &[]);
    image["reason"] = json!({
        "direct": [],
        "root_unit": "image",
        "origin": { "kind": "layer_commit", "layer": LAYER, "commit": COMMIT },
    });
    let plan = plan(&[image], &["image"]);
    let impact = analyze(&plan, &BTreeMap::new(), &BTreeSet::new());
    let image = name("image");
    assert_eq!(names(impact.changed_targets()), ["image"]);
    assert!(impact.roots().is_empty());
    let reason = impact.reason(&image).expect("image attribution");
    assert!(matches!(
        reason.roots.get(&image),
        Some(Some(YoctoChangeOrigin::LayerCommit { layer, commit }))
            if layer.as_str() == LAYER && commit.as_str() == COMMIT
    ));
}

proptest! {
    #[test]
    fn signature_is_independent_of_pair_permutation(
        pairs in prop::collection::vec(("[a-z_]{0,16}", "[a-f0-9]{0,16}"), 0..40),
        rotate in any::<usize>(),
    ) {
        let mut pairs: Vec<_> = pairs
            .iter()
            .map(|(task, unihash)| (task.as_str(), unihash.as_str()))
            .collect();
        let signature = canonical_signature(&pairs);
        let len = pairs.len();
        if len > 0 {
            pairs.rotate_left(rotate % len);
            pairs.reverse();
        }
        prop_assert_eq!(canonical_signature(&pairs), signature);
    }

    #[test]
    fn successful_signatures_ignore_cache_evictions_unless_forced(
        missing in prop::collection::btree_set("do_[a-z]{1,8}", 0..16),
        unconfirmed in any::<bool>(),
        force in any::<bool>(),
    ) {
        let mut recipe = unit("recipe", "recipe", &[]);
        recipe["missing_sstate"] = json!(missing);
        recipe["reason"] = json!({ "direct": [{ "kind": "variable", "name": "SRC_URI" }] });
        let plan = plan(&[recipe], &["recipe"]);
        let recipe = name("recipe");
        let sig = signature(SIGNATURE);
        let record = if unconfirmed {
            History { actual_success: Some(sig), ..History::default() }
        } else {
            History { last_success: Some(sig), ..History::default() }
        };
        let rebuild = if force { BTreeSet::from([recipe.clone()]) } else { BTreeSet::new() };
        let impact = analyze(&plan, &BTreeMap::from([(recipe.clone(), record)]), &rebuild);
        let expected = if force { UnitImpact::Changed } else { UnitImpact::Unchanged };
        prop_assert_eq!(impact.state(&recipe), Some(expected));
        prop_assert_eq!(impact.is_forced(&recipe), force);
        prop_assert_eq!(impact.reason(&recipe), None);
        prop_assert!(impact.roots().is_empty());
    }
}
