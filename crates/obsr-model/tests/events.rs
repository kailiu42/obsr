use obsr_model::events::{
    BuildCancelledV1, BuildFinishedV1, Event, EventPayload, ProjectChange, ProjectChangedV1,
    RepoAbortV1, RepoFinishedV1, RepoRebuildV1, RepoScanV1, RepoWipeV1, SourceChange,
    SourceChangedV1,
};
use obsr_model::types::{Attempt, BuildOutcome, JobId, PackageCode, ProjectName, Prpa, Rev};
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
    assert_eq!(E::VERSION, 1, "{event_type}");
    assert_eq!(
        serde_json::to_value(&expected).expect("encode v1 payload"),
        golden,
        "{event_type}"
    );
    assert_eq!(
        Event::decode(event_type, 1, golden).expect("decode frozen v1 payload"),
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
    let cases = [
        ("project.changed", json!(["home:alice", "meta"])),
        (
            "project.changed",
            json!({"project": "home::alice", "change": "meta"}),
        ),
        (
            "project.changed",
            json!({"project": "home:alice", "change": "rename"}),
        ),
        (
            "source.changed",
            json!({"project": "home:alice", "change": "commit"}),
        ),
        (
            "source.changed",
            json!({
                "project": "home:alice", "package": "hello", "change": "commit", "rev": "latest"
            }),
        ),
        ("repo.rebuild", json!({"project": "home:alice", "code": 3})),
        (
            "repo.wipe",
            json!({"project": "home:alice", "arch": ["x86_64"]}),
        ),
        (
            "repo.abort",
            json!({"project": "home:alice", "arch": ["x86_64"]}),
        ),
        (
            "repo.scan",
            json!({"project": "home:alice", "repository": "Factory"}),
        ),
        (
            "build.finished",
            json!({
                "project": "home:alice", "repository": "Factory", "arch": "x86_64",
                "package": "hello", "job_id": 42, "attempt": -1, "outcome": "failed"
            }),
        ),
        (
            "build.cancelled",
            json!({
                "project": "home:alice", "repository": "Factory", "arch": "x86_64",
                "package": "hello", "job_id": 42
            }),
        ),
        (
            "repo.finished",
            json!({"project": "home:alice", "repository": "Factory"}),
        ),
    ];
    for (event_type, payload) in cases {
        let input = payload.to_string();
        assert!(
            Event::decode(event_type, 1, payload).is_err(),
            "{event_type} v1 accepted malformed payload {input}"
        );
    }
}
