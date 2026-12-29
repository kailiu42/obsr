use obsr_model::events::{
    AbortMode, ArtifactTransferredV1, BuildCancelledV1, BuildFinishedV1, Event, EventPayload,
    LayerSyncedV1, ProjectChange, ProjectChangedV1, RepoAbortJob, RepoAbortV1, RepoAbortV2,
    RepoAbortV3, RepoAbortV4, RepoFinishedV1, RepoFinishedV2, RepoRebuildV1, RepoScanV1,
    RepoWipeV1, SccPolicyChangedV1, SccRunStoppedV1, SccSlotOutcome, SccSlotSettledV1,
    SourceChange, SourceChangedV1, SourceServiceChangedV1, YoctoConfigChangedV1,
    YoctoPlanRequestedV1,
};
use obsr_model::scc::{Generation, PolicyRevision, RunState};
use obsr_model::service::{ServiceMark, ServiceRunId};
use obsr_model::types::{
    Attempt, BuildOutcome, JobId, PackageCode, ProjectName, Prpa, PublicationGeneration,
    RepositoryId, Rev, TransferKind,
};
use serde_json::{Value, json};

fn project() -> ProjectName {
    "home:alice".parse().expect("valid project name")
}

fn target() -> Prpa {
    "home:alice/Factory/x86_64"
        .parse()
        .expect("valid build target")
}

fn assert_golden<E: EventPayload>(
    event_type: &str,
    fixture: &str,
    expected: E,
    variant: impl FnOnce(E) -> Event,
) {
    let golden: Value = serde_json::from_str(fixture).expect("valid golden JSON");
    assert_eq!(E::TYPE, event_type);
    assert_eq!(
        serde_json::to_value(&expected).expect("encode payload"),
        golden,
        "{event_type}"
    );
    assert_eq!(
        Event::decode(event_type, E::VERSION, golden).expect("decode frozen payload"),
        variant(expected),
        "{event_type}"
    );
}

#[test]
fn project_changed_v1() {
    assert_golden(
        "project.changed",
        include_str!("data/events/project.changed.v1.json"),
        ProjectChangedV1::new(project(), ProjectChange::Config),
        Event::ProjectChangedV1,
    );
}

#[test]
fn scc_policy_changed_v1() {
    assert_eq!(SccPolicyChangedV1::VERSION, 1);
    assert_golden(
        "project.scc_policy.changed",
        include_str!("data/events/project.scc_policy.changed.v1.json"),
        SccPolicyChangedV1::new(19, project(), PolicyRevision(42)),
        Event::SccPolicyChangedV1,
    );
}

#[test]
fn scc_run_stopped_v1() {
    assert_eq!(SccRunStoppedV1::VERSION, 1);
    assert_golden(
        "scc.run.stopped",
        include_str!("data/events/scc.run.stopped.v1.json"),
        SccRunStoppedV1::new(
            19,
            "x86_64".parse().expect("valid build architecture"),
            Generation(42),
            73,
            2,
            RunState::Held,
        ),
        Event::SccRunStoppedV1,
    );
}

#[test]
fn scc_slot_settled_v1() {
    assert_eq!(SccSlotSettledV1::VERSION, 1);
    assert_golden(
        "scc.slot.settled",
        include_str!("data/events/scc.slot.settled.v1.json"),
        SccSlotSettledV1::new(
            19,
            "x86_64".parse().expect("valid build architecture"),
            Generation(42),
            JobId::new(4_294_967_297),
            Attempt::new(2),
            SccSlotOutcome::Succeeded,
        ),
        Event::SccSlotSettledV1,
    );
}

#[test]
fn source_changed_v1() {
    let mut expected = SourceChangedV1::new(
        project(),
        "hello".parse().expect("valid package name"),
        SourceChange::Commit,
    );
    expected.rev = Some(Rev::new(42));
    expected.srcmd5 = Some(
        "0123456789abcdef0123456789abcdef"
            .parse()
            .expect("valid source digest"),
    );
    assert_golden(
        "source.changed",
        include_str!("data/events/source.changed.v1.json"),
        expected,
        Event::SourceChangedV1,
    );
}

#[test]
fn layer_synced_v1() {
    let commit = "0123456789abcdef0123456789abcdef01234567"
        .parse()
        .expect("valid Git commit");
    assert_golden(
        "layer.synced",
        include_str!("data/events/layer.synced.v1.json"),
        LayerSyncedV1::new(project(), commit, 19),
        Event::LayerSyncedV1,
    );
}

#[test]
fn yocto_config_changed_v1() {
    assert_golden(
        "yocto.config.changed",
        include_str!("data/events/yocto.config.changed.v1.json"),
        YoctoConfigChangedV1::new(project(), 42),
        Event::YoctoConfigChangedV1,
    );
}

#[test]
fn yocto_plan_requested_v1() {
    assert_eq!(YoctoPlanRequestedV1::VERSION, 1);
    let mut expected = YoctoPlanRequestedV1::new(project());
    expected.repository = Some("Factory".parse().expect("valid repository name"));
    expected.arch = Some("x86_64".parse().expect("valid architecture"));
    assert_golden(
        "yocto.plan.requested",
        include_str!("data/events/yocto.plan.requested.v1.json"),
        expected,
        Event::YoctoPlanRequestedV1,
    );
    assert_golden(
        "yocto.plan.requested",
        include_str!("data/events/yocto.plan.requested.v1.project.json"),
        YoctoPlanRequestedV1::new(project()),
        Event::YoctoPlanRequestedV1,
    );
}

#[test]
fn yocto_plan_requested_v1_supports_independent_filters() {
    let mut repository_only = YoctoPlanRequestedV1::new(project());
    repository_only.repository = Some("Factory".parse().expect("valid repository name"));
    let mut arch_only = YoctoPlanRequestedV1::new(project());
    arch_only.arch = Some("x86_64".parse().expect("valid architecture"));

    for (payload, expected) in [
        (
            json!({"project": "home:alice", "repository": "Factory"}),
            repository_only,
        ),
        (
            json!({"project": "home:alice", "arch": "x86_64"}),
            arch_only,
        ),
    ] {
        assert_eq!(serde_json::to_value(&expected).expect("encode"), payload);
        assert_eq!(
            Event::decode("yocto.plan.requested", 1, payload).expect("decode"),
            Event::YoctoPlanRequestedV1(expected)
        );
    }
}

const SOURCE_SERVICE_V1: &str = include_str!("data/events/source.service.changed.v1.json");

#[test]
fn source_service_changed_v1() {
    assert_eq!(SourceServiceChangedV1::VERSION, 1);
    assert_golden(
        "source.service.changed",
        SOURCE_SERVICE_V1,
        SourceServiceChangedV1::new(
            project(),
            "hello".parse().expect("valid package name"),
            Rev::new(42),
            ServiceRunId::new(17).expect("positive run ID"),
            ServiceMark(
                "0123456789abcdef0123456789abcdef"
                    .parse()
                    .expect("valid mark"),
            ),
        ),
        Event::SourceServiceChangedV1,
    );
}

#[test]
fn source_service_invalidation_rejects_invalid_identity() {
    let golden: Value = serde_json::from_str(SOURCE_SERVICE_V1).expect("valid golden JSON");
    for (field, invalid) in [("run_id", json!(0)), ("mark", json!("not-a-checksum"))] {
        let mut payload = golden.clone();
        payload[field] = invalid;
        assert!(
            Event::decode("source.service.changed", 1, payload).is_err(),
            "accepted invalid {field}"
        );
    }
}

#[test]
fn repo_rebuild_v1() {
    let mut expected = RepoRebuildV1::new(project());
    expected.package = Some("hello:extra".parse().expect("valid build flavor"));
    expected.repository = Some("Factory".parse().expect("valid repository name"));
    expected.arch = Some("x86_64".parse().expect("valid architecture"));
    expected.code = Some(PackageCode::Failed);
    assert_golden(
        "repo.rebuild",
        include_str!("data/events/repo.rebuild.v1.json"),
        expected,
        Event::RepoRebuildV1,
    );
}

#[test]
fn repo_wipe_v1() {
    let mut expected = RepoWipeV1::new(project());
    expected.package = Some("hello".parse().expect("valid build package"));
    expected.repository = Some("Factory".parse().expect("valid repository name"));
    expected.arch = Some("aarch64".parse().expect("valid architecture"));
    assert_golden(
        "repo.wipe",
        include_str!("data/events/repo.wipe.v1.json"),
        expected,
        Event::RepoWipeV1,
    );
}

#[test]
fn repo_rebuild_v1_with_repository_id() {
    let (project, repository, arch) = target().into_parts();
    let mut expected = RepoRebuildV1::new(project);
    expected.package = Some("hello:extra".parse().expect("valid build flavor"));
    expected.repository = Some(repository);
    expected.arch = Some(arch);
    expected.repository_id = Some(42);
    assert_golden(
        "repo.rebuild",
        include_str!("data/events/repo.rebuild.v1.repository-id.json"),
        expected,
        Event::RepoRebuildV1,
    );
}

#[test]
fn repo_wipe_v1_with_repository_id() {
    let (project, repository, arch) = target().into_parts();
    let mut expected = RepoWipeV1::new(project);
    expected.package = Some("hello:extra".parse().expect("valid build flavor"));
    expected.repository = Some(repository);
    expected.arch = Some(arch);
    expected.repository_id = Some(42);
    assert_golden(
        "repo.wipe",
        include_str!("data/events/repo.wipe.v1.repository-id.json"),
        expected,
        Event::RepoWipeV1,
    );
}

#[test]
fn repo_abort_v1() {
    let mut expected = RepoAbortV1::new(project());
    expected.package = Some("hello:extra".parse().expect("valid build flavor"));
    expected.repository = Some("Factory".parse().expect("valid repository name"));
    expected.arch = Some("aarch64".parse().expect("valid architecture"));
    assert_golden(
        "repo.abort",
        include_str!("data/events/repo.abort.v1.json"),
        expected,
        Event::RepoAbortV1,
    );
}

#[test]
fn repo_abort_v2() {
    let mut expected = RepoAbortV2::new(project(), AbortMode::Restart);
    expected.package = Some("hello:extra".parse().expect("valid build flavor"));
    expected.repository = Some("Factory".parse().expect("valid repository name"));
    expected.arch = Some("aarch64".parse().expect("valid architecture"));
    assert_golden(
        "repo.abort",
        include_str!("data/events/repo.abort.v2.json"),
        expected,
        Event::RepoAbortV2,
    );
}

#[test]
fn repo_abort_v3() {
    let fixture = include_str!("data/events/repo.abort.v3.json");
    assert_eq!(RepoAbortV3::VERSION, 3);
    assert_golden(
        "repo.abort",
        fixture,
        RepoAbortV3::new(
            target(),
            42,
            AbortMode::Restart,
            vec![RepoAbortJob {
                package: "hello:extra".parse().expect("valid build flavor"),
                job_id: JobId::new(4_294_967_297),
            }],
        ),
        Event::RepoAbortV3,
    );

    let payload: Value = serde_json::from_str(fixture).expect("valid v3 golden JSON");
    for version in [1, 2, 4] {
        assert!(
            Event::decode("repo.abort", version, payload.clone()).is_err(),
            "v3 payload accepted at v{version}"
        );
    }
    assert_eq!(
        Event::decode("repo.abort", 5, payload.clone()).expect("preserve unsupported version"),
        Event::Unknown {
            event_type: "repo.abort".to_owned(),
            version: 5,
            payload,
        }
    );
}

#[test]
fn repo_abort_v4() {
    assert_eq!(RepoAbortV4::VERSION, 4);
    assert_golden(
        "repo.abort",
        include_str!("data/events/repo.abort.v4.json"),
        RepoAbortV4::new(
            target(),
            42,
            "hello:extra".parse().expect("valid build flavor"),
            JobId::new(4_294_967_297),
            Attempt::new(2),
        ),
        Event::RepoAbortV4,
    );
}

#[test]
fn repo_abort_v4_requires_all_fields() {
    let golden: Value = serde_json::from_str(include_str!("data/events/repo.abort.v4.json"))
        .expect("valid v4 golden JSON");
    for field in ["target", "repository_id", "package", "job_id", "attempt"] {
        let mut payload = golden.clone();
        payload.as_object_mut().expect("object").remove(field);
        assert!(
            Event::decode("repo.abort", 4, payload).is_err(),
            "v4 payload accepted without {field}"
        );
    }
}

#[test]
fn repo_abort_v1_converts_to_kill_and_preserves_filters() {
    let v1: RepoAbortV1 = serde_json::from_str(include_str!("data/events/repo.abort.v1.json"))
        .expect("valid v1 golden JSON");
    let v2 = RepoAbortV2::from(v1);
    assert_eq!(v2.mode, AbortMode::Kill);
    assert_eq!(
        serde_json::to_value(v2).expect("encode converted request"),
        json!({
            "project": "home:alice",
            "package": "hello:extra",
            "repository": "Factory",
            "arch": "aarch64",
            "mode": "kill"
        })
    );
}

#[test]
fn build_finished_v1() {
    assert_golden(
        "build.finished",
        include_str!("data/events/build.finished.v1.json"),
        BuildFinishedV1::new(
            target(),
            "hello:extra".parse().expect("valid build flavor"),
            JobId::new(4_294_967_297),
            Attempt::new(2),
            BuildOutcome::Succeeded,
        ),
        Event::BuildFinishedV1,
    );
}

#[test]
fn build_cancelled_v1() {
    assert_golden(
        "build.cancelled",
        include_str!("data/events/build.cancelled.v1.json"),
        BuildCancelledV1::new(
            target(),
            "hello:extra".parse().expect("valid build flavor"),
            JobId::new(4_294_967_297),
            Attempt::new(0),
        ),
        Event::BuildCancelledV1,
    );
}

#[test]
fn artifact_transferred_v1() {
    assert_eq!(ArtifactTransferredV1::VERSION, 1);
    for (kind, fixture) in [
        (
            TransferKind::Release,
            include_str!("data/events/artifact.transferred.v1.json"),
        ),
        (
            TransferKind::Aggregate,
            include_str!("data/events/artifact.transferred.v1.aggregate.json"),
        ),
    ] {
        assert_golden(
            "artifact.transferred",
            fixture,
            ArtifactTransferredV1::new(4_294_967_297, kind, 42, 51, 2),
            Event::ArtifactTransferredV1,
        );
    }
}

#[test]
fn repo_scan_v1() {
    assert_golden(
        "repo.scan",
        include_str!("data/events/repo.scan.v1.json"),
        RepoScanV1::new(target()),
        Event::RepoScanV1,
    );
}

#[test]
fn repo_finished_v1() {
    assert_golden(
        "repo.finished",
        include_str!("data/events/repo.finished.v1.json"),
        RepoFinishedV1::new(target()),
        Event::RepoFinishedV1,
    );
}

#[test]
fn repo_finished_v2() {
    assert_golden(
        "repo.finished",
        include_str!("data/events/repo.finished.v2.json"),
        RepoFinishedV2::new(
            target(),
            RepositoryId::try_from(42).expect("valid repository id"),
            Some(PublicationGeneration::try_from(7).expect("valid publication generation")),
        ),
        Event::RepoFinishedV2,
    );
}

#[test]
fn repo_finished_v2_without_row() {
    assert_golden(
        "repo.finished",
        include_str!("data/events/repo.finished.v2.no-row.json"),
        RepoFinishedV2::new(
            target(),
            RepositoryId::try_from(42).expect("valid repository id"),
            None,
        ),
        Event::RepoFinishedV2,
    );
}

#[test]
fn repo_finished_versions_dispatch() {
    let v1_payload: Value = serde_json::from_str(include_str!("data/events/repo.finished.v1.json"))
        .expect("valid v1 golden JSON");
    let v2_payload: Value = serde_json::from_str(include_str!("data/events/repo.finished.v2.json"))
        .expect("valid v2 golden JSON");
    let v1 = Event::RepoFinishedV1(RepoFinishedV1::new(target()));

    assert_eq!(
        Event::decode("repo.finished", 1, v1_payload.clone()).expect("decode v1 payload"),
        v1
    );
    assert!(
        Event::decode("repo.finished", 2, v1_payload).is_err(),
        "v2 must reject v1 payloads without a repository id"
    );
    assert!(matches!(
        Event::decode("repo.finished", 2, v2_payload.clone()).expect("decode v2 payload"),
        Event::RepoFinishedV2(_)
    ));
    assert_eq!(
        Event::decode("repo.finished", 1, v2_payload.clone()).expect("v1 ignores v2 fields"),
        v1
    );
    assert_eq!(
        Event::decode("repo.finished", 3, v2_payload.clone()).expect("preserve unknown version"),
        Event::Unknown {
            event_type: "repo.finished".to_owned(),
            version: 3,
            payload: v2_payload,
        }
    );
}

#[test]
fn known_version_accepts_missing_optional_fields_and_ignores_future_fields() {
    let original = json!({"project": "home:alice", "package": "hello", "change": "meta"});
    let extended = json!({
        "project": "home:alice",
        "package": "hello",
        "change": "meta",
        "source_format": {"kind": "git"}
    });

    for payload in [original.clone(), extended] {
        let Event::SourceChangedV1(source) =
            Event::decode("source.changed", 1, payload).expect("decode v1 payload")
        else {
            panic!("same-version payloads must retain their known variant");
        };
        assert_eq!(
            serde_json::to_value(source).expect("encode v1 payload"),
            original
        );
    }
}

#[test]
fn repository_commands_can_target_the_entire_project() {
    let project_scope = json!({"project": "home:alice"});
    let rebuild = RepoRebuildV1::new(project());
    let wipe = RepoWipeV1::new(project());
    let abort = RepoAbortV1::new(project());
    let restart = RepoAbortV2::new(project(), AbortMode::Restart);
    let restart_scope = json!({"project": "home:alice", "mode": "restart"});

    assert_eq!(
        serde_json::to_value(&rebuild).expect("encode project-wide rebuild"),
        project_scope
    );
    assert_eq!(
        serde_json::to_value(&wipe).expect("encode project-wide wipe"),
        project_scope
    );
    assert_eq!(
        serde_json::to_value(&abort).expect("encode project-wide abort"),
        project_scope
    );
    assert_eq!(
        serde_json::to_value(&restart).expect("encode project-wide restart"),
        restart_scope
    );
    assert_eq!(
        Event::decode("repo.rebuild", 1, project_scope.clone())
            .expect("decode project-wide rebuild"),
        Event::RepoRebuildV1(rebuild)
    );
    assert_eq!(
        Event::decode("repo.wipe", 1, project_scope.clone()).expect("decode project-wide wipe"),
        Event::RepoWipeV1(wipe)
    );
    assert_eq!(
        Event::decode("repo.abort", 1, project_scope).expect("decode project-wide abort"),
        Event::RepoAbortV1(abort)
    );
    assert_eq!(
        Event::decode("repo.abort", 2, restart_scope).expect("decode project-wide restart"),
        Event::RepoAbortV2(restart)
    );
}

#[test]
fn unknown_type_and_version_preserve_the_envelope() {
    for (event_type, version, payload) in [
        ("repo.publish", 1, json!({"targets": ["Factory/x86_64"]})),
        ("repo.publish", 7, json!([1, null, "future data"])),
        (
            "project.changed",
            2,
            json!({"project": "home:alice", "change": "meta"}),
        ),
        (
            "yocto.plan.requested",
            2,
            json!({"project": "home:alice", "arch": "x86_64"}),
        ),
    ] {
        let decoded = Event::decode(event_type, version, payload.clone())
            .expect("unknown pairs are not decoded as known payloads");
        assert_eq!(
            decoded,
            Event::Unknown {
                event_type: event_type.to_owned(),
                version,
                payload,
            }
        );
    }
}

#[test]
fn malformed_known_payloads_are_errors_not_unknown_events() {
    let v2: Value = serde_json::from_str(include_str!("data/events/repo.finished.v2.json"))
        .expect("valid v2 golden JSON");
    let missing = |field: &str| {
        let mut payload = v2.clone();
        payload.as_object_mut().expect("object").remove(field);
        ("repo.finished", 2, payload)
    };
    let invalid = |field: &str, value| {
        let mut payload = v2.clone();
        payload[field] = value;
        ("repo.finished", 2, payload)
    };

    let cases = [
        ("project.changed", 1, json!(["home:alice", "meta"])),
        (
            "project.changed",
            1,
            json!({"project": "home::alice", "change": "meta"}),
        ),
        (
            "project.changed",
            1,
            json!({"project": "home:alice", "change": "rename"}),
        ),
        (
            "source.changed",
            1,
            json!({"project": "home:alice", "change": "commit"}),
        ),
        (
            "source.changed",
            1,
            json!({
                "project": "home:alice", "package": "hello", "change": "commit", "rev": "latest"
            }),
        ),
        ("yocto.plan.requested", 1, json!({"repository": "Factory"})),
        ("yocto.plan.requested", 1, json!({"project": "home::alice"})),
        (
            "yocto.plan.requested",
            1,
            json!({"project": "home:alice", "arch": ["x86_64"]}),
        ),
        ("yocto.plan.requested", 1, json!(["home:alice"])),
        (
            "repo.rebuild",
            1,
            json!({"project": "home:alice", "code": 3}),
        ),
        (
            "repo.wipe",
            1,
            json!({"project": "home:alice", "arch": ["x86_64"]}),
        ),
        (
            "repo.abort",
            1,
            json!({"project": "home:alice", "arch": ["x86_64"]}),
        ),
        ("repo.abort", 2, json!({"project": "home:alice"})),
        (
            "repo.abort",
            2,
            json!({"project": "home:alice", "mode": "discard"}),
        ),
        (
            "repo.scan",
            1,
            json!({"project": "home:alice", "repository": "Factory"}),
        ),
        (
            "build.finished",
            1,
            json!({
                "project": "home:alice", "repository": "Factory", "arch": "x86_64",
                "package": "hello", "job_id": 42, "attempt": -1, "outcome": "failed"
            }),
        ),
        (
            "build.cancelled",
            1,
            json!({
                "project": "home:alice", "repository": "Factory", "arch": "x86_64",
                "package": "hello", "job_id": 42
            }),
        ),
        (
            "repo.finished",
            1,
            json!({"project": "home:alice", "repository": "Factory"}),
        ),
        missing("repository_id"),
        invalid("repository_id", json!(0)),
        invalid("repository_id", json!(-1)),
        invalid("repository_id", json!("42")),
        invalid("repository_id", json!(1.5)),
        invalid("publication_generation", json!(0)),
        invalid("publication_generation", json!(-1)),
        invalid("publication_generation", json!("7")),
        missing("publication_generation"),
        invalid("project", json!("home::alice")),
        missing("arch"),
        (
            "repo.finished",
            2,
            json!(["home:alice", "Factory", "x86_64", 42, 7]),
        ),
    ];
    for (event_type, version, payload) in cases {
        let input = payload.to_string();
        assert!(
            Event::decode(event_type, version, payload).is_err(),
            "{event_type} v{version} accepted malformed payload {input}"
        );
    }
}
