use super::*;
use obsr_db::build::scc::ledger::FrozenMember;
use obsr_db::transitions::StateMachine;
use serde_json::Value;

#[tokio::test]
async fn terminal_freezes_survive_recovery_and_retention() -> TestResult {
    for (on_limit, limit_state) in [
        (OnLimit::Held, RunState::Held),
        (OnLimit::Discard, RunState::Discarded),
    ] {
        let fixture = Fixture::start(1, on_limit, PolicyMode::Bounded).await?;
        let members = ["failed".parse()?, "graph".parse()?, "one:debug".parse()?];
        let components = [
            component("failed", &members[..1]),
            component("graph", &members[1..2]),
            component("ring", &members[2..]),
        ];
        let event = "source:initial";
        let mut runs = fixture.runs(event, &components).await?;
        let candidate = fixture.candidate(None, "private/retained-history").await?;
        let decisions = [
            (Stop::Failed, RunState::Failed),
            (Stop::GraphChanged, RunState::GraphChanged),
            (Stop::Limit, limit_state),
        ];

        let mut tx = fixture.begin().await?;
        ledger::stop(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            guard(runs[0], None),
            Stop::Failed,
            &json!({"discarded_transaction": true}),
        )
        .await?;
        tx.rollback().await?;

        let mut tx = fixture.begin().await?;
        let [limit]: [_; 1] = ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            None,
            &runs[2..],
            &[Component {
                candidate: Some(candidate),
                ..components[2]
            }],
        )
        .await?
        .try_into()
        .expect("one limit run");
        runs[2] = limit;
        let mut expected = Vec::new();
        for ((member, run), (stop, state)) in members.iter().zip(&runs).zip(decisions) {
            let diagnostic = json!({"reason": state.as_str(), "member": member.as_str()});
            assert_eq!(
                ledger::stop(
                    &mut tx,
                    &fixture.epoch,
                    &fixture.target,
                    guard(*run, None),
                    stop,
                    &diagnostic,
                )
                .await?,
                state
            );
            expected.push(FrozenMember {
                member: member.as_str().to_owned(),
                generation: run.generation,
                source_run_id: run.id,
                wave: 1,
                state,
                diagnostic: Some(diagnostic),
            });
        }
        tx.commit().await?;

        let mut recovery = fixture.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *recovery)
            .await?;
        assert!(
            ledger::active_runs(&mut recovery, &fixture.target)
                .await?
                .is_empty()
        );
        assert_eq!(
            ledger::frozen_members(&mut recovery, &fixture.target).await?,
            expected
        );
        recovery.commit().await?;

        let mut tx = fixture.begin().await?;
        let cutoff = time::OffsetDateTime::now_utc() + time::Duration::minutes(1);
        assert_eq!(
            ledger::retire_terminal(&mut tx, &fixture.target, cutoff).await?,
            4
        );
        tx.commit().await?;
        assert!(views::collect_view(fixture.pool(), &fixture.target, candidate).await?);

        let mut tx = fixture.begin().await?;
        for run in runs {
            assert!(
                ledger::read_run(&mut tx, &fixture.target, run.id)
                    .await?
                    .is_none()
            );
        }
        assert_eq!(
            ledger::start(
                &mut tx,
                &fixture.epoch,
                &fixture.target,
                Start {
                    events: &[event],
                    policy_revision: fixture.revision,
                    stable: None,
                    replaces: &[],
                    components: &components,
                },
            )
            .await?,
            Started::Duplicate
        );
        assert_eq!(
            ledger::frozen_members(&mut tx, &fixture.target).await?,
            expected
        );
        tx.commit().await?;
        fixture.close().await;
    }
    Ok(())
}

async fn publish(
    fixture: &Fixture,
    base: Option<ViewRevision>,
    key: &str,
) -> TestResult<ViewRevision> {
    let mut tx = fixture.begin().await?;
    let revision = views::create_view(
        &mut tx,
        &fixture.target,
        ViewKind::Ordinary,
        base,
        &artifact(key),
    )
    .await?;
    views::publish_ordinary(&mut tx, &fixture.epoch, &fixture.target, base, revision).await?;
    tx.commit().await?;
    Ok(revision)
}

async fn hold(
    fixture: &Fixture,
    tx: &mut PgTransaction<'_>,
    run: RunVersion,
    stable: ViewRevision,
    ring: Component<'_>,
    diagnostic: &Value,
) -> TestResult<RunVersion> {
    let [held]: [_; 1] = ledger::reconcile(
        tx,
        &fixture.epoch,
        &fixture.target,
        Some(stable),
        &[run],
        &[ring],
    )
    .await?
    .try_into()
    .expect("one replacement run");
    assert_eq!(
        ledger::stop(
            tx,
            &fixture.epoch,
            &fixture.target,
            guard(held, Some(stable)),
            Stop::Limit,
            diagnostic,
        )
        .await?,
        RunState::Held
    );
    Ok(held)
}

#[tokio::test]
async fn external_thaw_is_atomic_and_member_scoped() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let names = ["anchor".parse()?, "one:debug".parse()?, "two".parse()?];
    let initial = publish(&fixture, None, "stable/initial").await?;
    let candidate = fixture.candidate(Some(initial), "private/held").await?;
    let diagnostic = json!({"blocked": "mutual dependencies"});
    let mut tx = fixture.begin().await?;
    let Started::New(_, runs) = ledger::start(
        &mut tx,
        &fixture.epoch,
        &fixture.target,
        Start {
            events: &["source:initial"],
            policy_revision: fixture.revision,
            stable: Some(initial),
            replaces: &[],
            components: &[
                component("anchor", &names[..1]),
                component("ring", &names[1..]),
            ],
        },
    )
    .await?
    else {
        panic!("initial event");
    };
    let held = hold(
        &fixture,
        &mut tx,
        runs[1],
        initial,
        Component {
            candidate: Some(candidate),
            ..component("ring", &names[1..])
        },
        &diagnostic,
    )
    .await?;
    tx.commit().await?;

    let stable = publish(&fixture, Some(initial), "stable/advanced").await?;
    let mut tx = fixture.begin().await?;
    let before = ledger::frozen_members(&mut tx, &fixture.target).await?;
    assert!(matches!(
        ledger::reconcile(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            Some(stable),
            &runs[..1],
            &[component("anchor", &names[..2])],
        )
        .await,
        Err(SccError::Conflict)
    ));
    let thaw = Start {
        events: &["source:one"],
        policy_revision: fixture.revision,
        stable: Some(stable),
        replaces: &[],
        components: &[component("one-only", &names[1..2])],
    };
    assert!(matches!(
        ledger::start(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            Start {
                stable: Some(initial),
                ..thaw
            },
        )
        .await,
        Err(SccError::Conflict)
    ));
    assert!(matches!(
        ledger::start(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            Start {
                components: &[
                    component("one-only", &names[1..2]),
                    component("duplicate", &names[1..2]),
                ],
                ..thaw
            },
        )
        .await,
        Err(SccError::Conflict)
    ));
    assert_eq!(
        ledger::frozen_members(&mut tx, &fixture.target).await?,
        before
    );
    let active = ledger::active_runs(&mut tx, &fixture.target).await?;
    let [anchor] = active.as_slice() else {
        panic!("rejected writes left more than the original anchor active");
    };
    assert_eq!(anchor.version, runs[0]);
    tx.commit().await?;

    let mut tx = fixture.begin().await?;
    let Started::New(generation, next) =
        ledger::start(&mut tx, &fixture.epoch, &fixture.target, thaw).await?
    else {
        panic!("new event after rejected starts");
    };
    assert_ne!(generation, held.generation);
    let new = ledger::read_run(&mut tx, &fixture.target, next[0].id)
        .await?
        .expect("thawed member's new run");
    assert_eq!(new.base_view, Some(stable));
    assert_eq!(new.candidate_view, None);
    assert_eq!(
        ledger::frozen_members(&mut tx, &fixture.target).await?,
        &before[1..]
    );
    let old = ledger::read_run(&mut tx, &fixture.target, held.id)
        .await?
        .expect("old held run");
    assert_eq!(
        (old.base_view, old.candidate_view),
        (Some(initial), Some(candidate))
    );
    tx.commit().await?;
    assert!(!views::collect_view(fixture.pool(), &fixture.target, candidate).await?);

    let mut tx = fixture.begin().await?;
    let other = [component("two-only", &names[2..])];
    assert_eq!(
        ledger::start(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            Start {
                components: &other,
                ..thaw
            },
        )
        .await?,
        Started::Duplicate
    );
    assert_eq!(
        ledger::frozen_members(&mut tx, &fixture.target).await?,
        &before[1..]
    );
    assert!(matches!(
        ledger::start(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            Start {
                events: &["source:two"],
                components: &other,
                ..thaw
            },
        )
        .await?,
        Started::New(..)
    ));
    assert!(
        ledger::frozen_members(&mut tx, &fixture.target)
            .await?
            .is_empty()
    );
    let old = ledger::read_run(&mut tx, &fixture.target, held.id)
        .await?
        .expect("held diagnostic history");
    assert_eq!((old.base_view, old.candidate_view), (None, None));
    assert_eq!(old.state, RunState::Held);
    assert_eq!(old.diagnostic, Some(diagnostic));
    tx.commit().await?;
    assert!(views::collect_view(fixture.pool(), &fixture.target, candidate).await?);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn only_effective_policy_changes_thaw_and_release_held_views() -> TestResult {
    let fixture = Fixture::start(1, OnLimit::Held, PolicyMode::Bounded).await?;
    let stable = publish(&fixture, None, "stable/policy").await?;
    let names = ["one".parse()?];
    let actor = "scheduler-test".parse()?;
    let diagnostic = json!({"reason": "wave limit"});
    for (mode, event) in [
        (PolicyMode::Observe, "source:observe-next"),
        (PolicyMode::Legacy, "source:legacy-next"),
    ] {
        let current = get_policy(fixture.pool(), fixture.project).await?;
        let candidate = fixture.candidate(Some(stable), "private/policy").await?;
        let mut tx = fixture.begin().await?;
        let Started::New(_, runs) = ledger::start(
            &mut tx,
            &fixture.epoch,
            &fixture.target,
            Start {
                events: &[event],
                policy_revision: current.revision,
                stable: Some(stable),
                replaces: &[],
                components: &[component("ring", &names)],
            },
        )
        .await?
        else {
            panic!("new policy test generation");
        };
        let held = hold(
            &fixture,
            &mut tx,
            runs[0],
            stable,
            Component {
                candidate: Some(candidate),
                ..component("ring", &names)
            },
            &diagnostic,
        )
        .await?;
        tx.commit().await?;

        let mut tx = fixture.begin().await?;
        let explicit = write_policy(
            &mut tx,
            fixture.project,
            current.revision,
            PolicyOptions {
                on_limit: None,
                ..current.explicit.clone()
            },
            &actor,
        )
        .await?;
        assert_ne!(explicit.revision, current.revision);
        assert_eq!(explicit.effective_revision, current.effective_revision);
        assert_eq!(
            ledger::invalidate_policy(&mut tx, &fixture.epoch, &fixture.target).await?,
            0
        );
        assert_eq!(
            ledger::frozen_members(&mut tx, &fixture.target).await?[0].source_run_id,
            held.id
        );
        tx.commit().await?;
        assert!(!views::collect_view(fixture.pool(), &fixture.target, candidate).await?);

        let mut tx = fixture.begin().await?;
        let changed = write_policy(
            &mut tx,
            fixture.project,
            explicit.revision,
            PolicyOptions {
                mode: Some(mode),
                ..explicit.explicit
            },
            &actor,
        )
        .await?;
        assert!(
            ledger::frozen_members(&mut tx, &fixture.target)
                .await?
                .is_empty()
        );
        assert_eq!(
            ledger::invalidate_policy(&mut tx, &fixture.epoch, &fixture.target).await?,
            0
        );
        let old = ledger::read_run(&mut tx, &fixture.target, held.id)
            .await?
            .expect("held diagnostic history");
        assert_eq!(old.state, RunState::Held);
        assert_eq!(old.diagnostic.as_ref(), Some(&diagnostic));
        assert_eq!((old.base_view, old.candidate_view), (None, None));
        let pin = views::pin_stable(&mut tx, &fixture.target, views::PinKind::Reader)
            .await?
            .expect("ordinary stable view");
        assert_eq!(pin.revision, stable);
        if mode != PolicyMode::Legacy {
            write_policy(
                &mut tx,
                fixture.project,
                changed.revision,
                current.explicit,
                &actor,
            )
            .await?;
            assert!(
                ledger::frozen_members(&mut tx, &fixture.target)
                    .await?
                    .is_empty()
            );
        }
        tx.commit().await?;
        assert!(views::collect_view(fixture.pool(), &fixture.target, candidate).await?);
    }
    fixture.close().await;
    Ok(())
}
