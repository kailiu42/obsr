use obsr_model::scc::{Equivalence, OnLimit, PolicyError, PolicyMode, PolicyOptions, Scope};
use obsr_model::xml::{ProjectMeta, XmlError, from_str_strict, to_string};
use serde_json::{Value, json};

#[test]
fn distinguishes_explicit_defaults_and_empty_lists_from_omission() {
    let implicit: PolicyOptions = serde_json::from_value(json!({})).expect("default policy");
    let options = json!({
        "mode": "legacy",
        "max_waves": 2,
        "on_limit": "held",
        "equivalence": "meta",
        "scope": "internal",
        "internal_edges": [],
        "downstream_edges": [],
        "required_local_producers": []
    });
    let explicit: PolicyOptions = serde_json::from_value(options.clone()).expect("explicit policy");
    let effective = implicit.effective();
    assert_eq!(effective.mode, PolicyMode::Legacy);
    assert_eq!(effective.max_waves.get(), 2);
    assert_eq!(effective.on_limit, OnLimit::Held);
    assert_eq!(effective.equivalence, Equivalence::Meta);
    assert_eq!(effective.scope, Scope::Internal);
    assert_eq!(explicit.effective(), effective);
    assert_ne!(explicit, implicit);
    assert_eq!(
        serde_json::to_value(explicit).expect("encode policy"),
        options
    );
    assert_eq!(
        serde_json::to_value(implicit).expect("encode policy"),
        json!({})
    );
}

#[test]
fn wave_limits_are_validated_on_decode() {
    for limit in [1_u8, 2, 16] {
        let explicit: PolicyOptions =
            serde_json::from_value(json!({"max_waves": limit, "on_limit": "discard"}))
                .expect("valid wave budget");
        let effective = explicit.effective();
        assert_eq!(effective.max_waves.get(), limit);
        assert_eq!(effective.on_limit, OnLimit::Discard);
    }
    for limit in [-1, 0, 17, 256] {
        assert!(serde_json::from_value::<PolicyOptions>(json!({"max_waves": limit})).is_err());
    }
}

#[test]
fn downstream_allowlist_can_be_staged_but_not_activated_under_internal_scope() {
    let project = "Factory".parse().expect("valid project");
    let staged = json!({
        "equivalence": "rpm-interface-v1",
        "downstream_edges": [edge()]
    });
    let explicit: PolicyOptions = serde_json::from_value(staged.clone()).expect("valid policy");
    assert_eq!(explicit.validate(&project), Ok(()));

    for mode in ["observe", "bounded"] {
        let mut enabled = staged.clone();
        enabled["mode"] = json!(mode);
        let policy: PolicyOptions = serde_json::from_value(enabled.clone()).expect("valid fields");
        assert_eq!(policy.validate(&project), Err(PolicyError::DownstreamScope));

        enabled["scope"] = json!("internal-and-downstream");
        let policy: PolicyOptions = serde_json::from_value(enabled.clone()).expect("valid policy");
        assert_eq!(policy.validate(&project), Ok(()));

        enabled["equivalence"] = json!("meta");
        enabled["scope"] = json!("internal");
        let policy: PolicyOptions = serde_json::from_value(enabled).expect("staged meta policy");
        assert_eq!(policy.validate(&project), Ok(()));
    }
}

#[test]
fn selectors_reject_inexact_foreign_and_special_task_edges() {
    let project = "Factory".parse().expect("valid project");
    let mut wildcard = edge();
    wildcard["target"] = json!("Factory/*/x86_64");
    let policy: PolicyOptions = serde_json::from_value(json!({"internal_edges": [wildcard]}))
        .expect("well-formed selector");
    assert_eq!(policy.validate(&project), Err(PolicyError::InexactSelector));

    let mut wildcard = edge();
    wildcard["binary"] = json!("libexample*");
    let policy: PolicyOptions = serde_json::from_value(json!({"internal_edges": [wildcard]}))
        .expect("well-formed selector");
    assert_eq!(policy.validate(&project), Err(PolicyError::InexactSelector));

    let policy: PolicyOptions = serde_json::from_value(json!({
        "required_local_producers": [{"target": "Other/standard/x86_64", "producer": "example"}]
    }))
    .expect("well-formed selector");
    assert_eq!(policy.validate(&project), Err(PolicyError::ForeignProject));

    let mut special_task = edge();
    special_task["producer"] = json!("_product:installer");
    let policy: PolicyOptions = serde_json::from_value(json!({"internal_edges": [special_task]}))
        .expect("well-formed selector");
    assert_eq!(policy.validate(&project), Err(PolicyError::InexactSelector));

    let mut invalid = edge();
    // The target contains a concrete arch; there is no wildcard or cross-PRPA
    // consumer filter independent of that target.
    invalid["target"] = json!("Factory/standard");
    assert!(serde_json::from_value::<PolicyOptions>(json!({"internal_edges": [invalid]})).is_err());
}

#[test]
fn policy_stays_out_of_project_metadata_xml() {
    let input = include_str!("data/upstream/samples/project-backend.xml");
    let project: ProjectMeta = from_str_strict(input).expect("ordinary project metadata");
    let canonical = to_string(&project).expect("encode project metadata");
    let attempt = canonical.replace(
        "</project>",
        "<scc_policy mode=\"bounded\" max_waves=\"1\"/></project>",
    );
    assert!(matches!(
        from_str_strict::<ProjectMeta>(&attempt),
        Err(XmlError::Unsupported { .. })
    ));
}

fn edge() -> Value {
    json!({
        "target": "Factory/standard/x86_64",
        "producer": "example:libs",
        "binary": "libexample1",
        "consumer": "use-example"
    })
}
