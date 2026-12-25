#![cfg(feature = "testing")]

use std::fmt::Debug;
use std::future::Future;
use std::time::Duration;

use obsr_db::testing::TestDb;
use obsr_db::yocto::domains::{create_domain, set_parent};
use obsr_db::yocto::hashequiv::{self, OutputReport, ReportError};
use obsr_db::yocto::pr::{self, AllocationError};
use serde_json::json;
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;
use tokio::time::timeout;

const METHOD: &str = "oe.hash";
const LOCK_DEADLINE: Duration = Duration::from_secs(5);

#[tokio::test]
async fn hash_reads_are_read_only_and_prefer_the_nearest_domain() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin hierarchy setup");
    let root = domain(&mut setup, "root").await;
    let branch = domain(&mut setup, "branch").await;
    let leaf = domain(&mut setup, "leaf").await;
    let other = domain(&mut setup, "other").await;
    set_parent(&mut setup, branch, Some(root))
        .await
        .expect("attach branch to root");
    set_parent(&mut setup, leaf, Some(branch))
        .await
        .expect("attach leaf to branch");

    for (id, unihash) in [
        (root, "root-uni"),
        (branch, "branch-uni"),
        (other, "other-uni"),
    ] {
        assert_eq!(
            hashequiv::report(
                &mut setup,
                id,
                output("common-task", "common-output", unihash)
            )
            .await
            .expect("report a domain-local output"),
            unihash
        );
    }
    hashequiv::report_equiv(&mut setup, root, METHOD, "root-only", "root-only-uni")
        .await
        .expect("report equivalence without an output");
    setup.commit().await.expect("publish hierarchy and reports");

    let mut read = pool.begin().await.expect("begin hash lookup");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *read)
        .await
        .expect("make planner transaction read-only");
    assert_eq!(
        hashequiv::get(&mut read, leaf, METHOD, "common-task")
            .await
            .expect("read task through nearest ancestor")
            .as_deref(),
        Some("branch-uni")
    );
    let mapping = hashequiv::get_outhash(&mut read, leaf, METHOD, "common-output")
        .await
        .expect("read output through nearest ancestor")
        .expect("branch output is visible");
    assert_eq!(mapping.domain_id, branch);
    assert_eq!(mapping.unihash, "branch-uni");
    assert_eq!(
        hashequiv::get(&mut read, leaf, METHOD, "root-only")
            .await
            .expect("fall back past the branch")
            .as_deref(),
        Some("root-only-uni")
    );
    assert!(
        hashequiv::exists(&mut read, leaf, "root-only-uni")
            .await
            .expect("find a visible equivalent signature")
    );
    assert!(
        !hashequiv::exists(&mut read, leaf, "other-uni")
            .await
            .expect("exclude a different trust domain")
    );
    read.commit().await.expect("finish planner lookup");

    let mut writer = pool.begin().await.expect("begin local report");
    assert_eq!(
        hashequiv::touch(&mut writer, leaf, &[(METHOD, "root-only")], Duration::ZERO)
            .await
            .expect("touch only the requested domain"),
        0
    );
    assert_eq!(
        hashequiv::report(
            &mut writer,
            leaf,
            output("common-task", "common-output", "leaf-uni"),
        )
        .await
        .expect("report against local evidence, not ancestor evidence"),
        "leaf-uni"
    );
    assert_eq!(
        hashequiv::get(&mut writer, branch, METHOD, "common-task")
            .await
            .expect("ancestors do not read descendants")
            .as_deref(),
        Some("branch-uni")
    );
    assert_eq!(
        hashequiv::get(&mut writer, leaf, METHOD, "common-task")
            .await
            .expect("read the newly shadowing local binding")
            .as_deref(),
        Some("leaf-uni")
    );
    writer.commit().await.expect("publish local report");
    fixture.close().await;
}

#[tokio::test]
async fn touch_refreshes_only_unlocked_stale_local_bindings() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin retention setup");
    let parent = domain(&mut setup, "parent").await;
    let child = domain(&mut setup, "child").await;
    set_parent(&mut setup, child, Some(parent))
        .await
        .expect("attach child to parent");
    let other_method = "oe.other";
    for (domain, method, taskhash) in [
        (parent, METHOD, "stale"),
        (child, METHOD, "stale"),
        (child, METHOD, "locked"),
        (child, other_method, "recent"),
        (child, other_method, "stale"),
    ] {
        hashequiv::report_equiv(&mut setup, domain, method, taskhash, "uni")
            .await
            .expect("record task equivalence");
    }
    sqlx::query(
        "UPDATE hashequiv_unihashes
         SET last_used_at = CASE WHEN taskhash = 'recent'
                                 THEN clock_timestamp() - interval '5 minutes'
                                 ELSE '2000-01-01 00:00:00 UTC' END",
    )
    .execute(&mut *setup)
    .await
    .expect("age the retention fixture");
    setup.commit().await.expect("publish the retention fixture");

    let retention = "SELECT domain_id, method, taskhash, last_used_at
                     FROM hashequiv_unihashes ORDER BY domain_id, method, taskhash";
    let mut touch = pool.acquire().await.expect("acquire retention session");
    let before = sqlx::query_as::<_, (i64, String, String, OffsetDateTime)>(retention)
        .fetch_all(&mut *touch)
        .await
        .expect("read the original retention timestamps");
    let mut holder = pool.begin().await.expect("begin competing transaction");
    sqlx::query_scalar::<_, i64>(
        "SELECT domain_id FROM hashequiv_unihashes
         WHERE domain_id = $1 AND method = $2 AND taskhash = 'locked'
         FOR UPDATE",
    )
    .bind(child)
    .bind(METHOD)
    .fetch_one(&mut *holder)
    .await
    .expect("lock a stale local binding");

    assert_eq!(
        timeout(
            LOCK_DEADLINE,
            hashequiv::touch(
                &mut touch,
                child,
                &[
                    (METHOD, "stale"),
                    (other_method, "recent"),
                    (METHOD, "locked"),
                    (METHOD, "stale"),
                ],
                hashequiv::TOUCH_INTERVAL,
            ),
        )
        .await
        .expect("refresh skips the locked binding without waiting")
        .expect("refresh the requested bindings"),
        1
    );
    holder.rollback().await.expect("release the row lock");
    let after = sqlx::query_as::<_, (i64, String, String, OffsetDateTime)>(retention)
        .fetch_all(&mut *touch)
        .await
        .expect("read the resulting retention timestamps");
    assert_eq!(before.len(), after.len());
    for ((id, method, taskhash, old), (new_id, new_method, new_taskhash, new)) in
        before.into_iter().zip(after)
    {
        assert_eq!(
            (id, &method, &taskhash),
            (new_id, &new_method, &new_taskhash)
        );
        if id == child && method == METHOD && taskhash == "stale" {
            assert!(new > old, "refresh the stale local binding");
        } else {
            assert_eq!(new, old, "leave binding {id}/{method}/{taskhash} untouched");
        }
    }
    drop(touch);
    fixture.close().await;
}

#[tokio::test]
async fn task_output_returns_the_first_report_when_timestamps_tie() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin output setup");
    let id = domain(&mut setup, "local").await;
    let one_source = json!({"PN": "one"});
    let one = OutputReport {
        source: Some(&one_source),
        ..output("task", "output-z", "uni")
    };
    let two_source = json!({"PN": "two"});
    let two = OutputReport {
        source: Some(&two_source),
        ..output("task", "output-a", "uni")
    };
    for report in [one, two] {
        hashequiv::report(&mut setup, id, report)
            .await
            .expect("report a distinct output for the same task");
    }
    sqlx::query("UPDATE hashequiv_outhashes SET created_at = '2000-01-01 00:00:00 UTC'")
        .execute(&mut *setup)
        .await
        .expect("tie the output timestamps deterministically");
    setup.commit().await.expect("publish the output reports");

    let mut read = pool.begin().await.expect("begin output lookup");
    let first = hashequiv::get_task_output(&mut read, id, METHOD, one.taskhash)
        .await
        .expect("look up a task with multiple outputs")
        .expect("the first output is visible");
    let second = hashequiv::get_outhash(&mut read, id, METHOD, two.outhash)
        .await
        .expect("look up the second output directly")
        .expect("the second output is visible");
    assert_output_mapping(&mut read, &first, id, one).await;
    assert_output_mapping(&mut read, &second, id, two).await;
    assert_eq!(first.created_at, second.created_at);
    assert!(first.id < second.id, "the lower identity breaks the tie");
    read.commit().await.expect("finish output lookup");
    fixture.close().await;
}

#[tokio::test]
async fn output_details_follow_output_evidence_without_refreshing_retention() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin output hierarchy setup");
    let root = domain(&mut setup, "root").await;
    let parent = domain(&mut setup, "parent").await;
    let child = domain(&mut setup, "child").await;
    let sibling = domain(&mut setup, "sibling").await;
    for (domain_id, ancestor) in [(parent, root), (child, parent), (sibling, parent)] {
        set_parent(&mut setup, domain_id, Some(ancestor))
            .await
            .expect("attach a domain to its ancestor");
    }

    let root_report = output("shared-task", "shared-output", "root-uni");
    let parent_source = json!({"PN": "parent"});
    let parent_report = OutputReport {
        source: Some(&parent_source),
        ..output("shared-task", "shared-output", "parent-uni")
    };
    let sibling_report = output("sibling-task", "sibling-output", "sibling-uni");
    let alternate_report = OutputReport {
        method: "alternate.hash",
        ..output("shared-task", "shared-output", "alternate-uni")
    };
    for (domain_id, report) in [
        (root, root_report),
        (parent, parent_report),
        (sibling, sibling_report),
        (child, alternate_report),
    ] {
        hashequiv::report(&mut setup, domain_id, report)
            .await
            .expect("report domain-local output evidence");
    }
    for (taskhash, unihash) in [
        ("pure-equiv", "pure-uni"),
        (parent_report.taskhash, "child-uni"),
    ] {
        hashequiv::report_equiv(&mut setup, child, METHOD, taskhash, unihash)
            .await
            .expect("report child equivalence without output evidence");
    }
    sqlx::query(
        "UPDATE hashequiv_outhashes
         SET created_at = CASE WHEN domain_id = $1
                               THEN TIMESTAMPTZ '1999-01-01 00:00:00 UTC'
                               ELSE TIMESTAMPTZ '2000-01-01 00:00:00 UTC' END",
    )
    .bind(root)
    .execute(&mut *setup)
    .await
    .expect("make the root output strictly older than the parent output");
    sqlx::query("UPDATE hashequiv_unihashes SET last_used_at = '2000-01-01 00:00:00 UTC'")
        .execute(&mut *setup)
        .await
        .expect("set retention timestamps independently of the clock");
    setup.commit().await.expect("publish hierarchy and reports");

    let retention = "SELECT domain_id, method, taskhash, last_used_at
                     FROM hashequiv_unihashes ORDER BY domain_id, method, taskhash";
    let before: Vec<(i64, String, String, OffsetDateTime)> = sqlx::query_as(retention)
        .fetch_all(pool)
        .await
        .expect("snapshot retention before lookup");
    let mut read = pool.begin().await.expect("begin output hierarchy lookup");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *read)
        .await
        .expect("make output hierarchy lookup read-only");

    for (taskhash, unihash) in [
        ("pure-equiv", "pure-uni"),
        (parent_report.taskhash, "child-uni"),
    ] {
        assert_eq!(
            hashequiv::get(&mut read, child, METHOD, taskhash)
                .await
                .expect("look up the child's explicit equivalence")
                .as_deref(),
            Some(unihash)
        );
    }
    for taskhash in ["pure-equiv", sibling_report.taskhash] {
        assert!(
            hashequiv::get_task_output(&mut read, child, METHOD, taskhash)
                .await
                .expect("look up a task without visible output evidence")
                .is_none(),
            "unexpected output evidence for {taskhash}"
        );
    }
    assert!(
        hashequiv::get_outhash(&mut read, child, METHOD, sibling_report.outhash)
            .await
            .expect("look up a sibling's output hash")
            .is_none()
    );

    for (lookup_domain, expected_domain, report) in [
        (child, parent, parent_report),
        (child, child, alternate_report),
        (sibling, sibling, sibling_report),
    ] {
        let by_task =
            hashequiv::get_task_output(&mut read, lookup_domain, report.method, report.taskhash)
                .await
                .expect("look up output evidence by task")
                .expect("the expected task output is visible");
        let by_output =
            hashequiv::get_outhash(&mut read, lookup_domain, report.method, report.outhash)
                .await
                .expect("look up output evidence by output hash")
                .expect("the expected output hash is visible");
        assert_output_mapping(&mut read, &by_task, expected_domain, report).await;
        assert_eq!(by_output, by_task);
    }
    read.commit().await.expect("finish the read-only lookup");
    let after: Vec<(i64, String, String, OffsetDateTime)> = sqlx::query_as(retention)
        .fetch_all(pool)
        .await
        .expect("snapshot retention after lookup");
    assert_eq!(before, after, "lookups must not refresh last_used_at");
    fixture.close().await;
}

#[tokio::test]
async fn concurrent_output_reports_use_the_oldest_mapping_and_preserve_provenance() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = committed_domain(pool).await;
    let mut first = pool.begin().await.expect("begin first output report");
    let mut second = pool.begin().await.expect("begin competing output report");
    let holder = backend_pid(&mut first).await;
    let waiter = backend_pid(&mut second).await;

    let source = json!({"builder": "first"});
    assert_eq!(
        hashequiv::report(
            &mut first,
            id,
            OutputReport {
                source: Some(&source),
                ..output("first-task", "shared-output", "first-uni")
            },
        )
        .await
        .expect("stage the canonical output report"),
        "first-uni"
    );
    let competing = hashequiv::report(
        &mut second,
        id,
        output("competing-task", "shared-output", "different-uni"),
    );
    assert_eq!(
        complete_after_release(pool, waiter, holder, first.commit(), competing)
            .await
            .expect("the report sees the prior writer's committed mapping"),
        "first-uni"
    );
    second.commit().await.expect("publish competing report");

    let mut tx = pool.begin().await.expect("begin provenance checks");
    hashequiv::report_equiv(&mut tx, id, METHOD, "prebound-task", "prebound-uni")
        .await
        .expect("register task equivalence without output evidence");
    assert_eq!(
        hashequiv::report(
            &mut tx,
            id,
            output("prebound-task", "shared-output", "unused-uni"),
        )
        .await
        .expect("do not replace a task's prior explicit equivalence"),
        "prebound-uni"
    );
    hashequiv::report(
        &mut tx,
        id,
        OutputReport {
            source: Some(&json!({"builder": "retry"})),
            ..output("first-task", "shared-output", "unused-uni")
        },
    )
    .await
    .expect("replay the original report");
    sqlx::query(
        "UPDATE hashequiv_outhashes SET created_at = TIMESTAMPTZ '2000-01-01 00:00:00 UTC'
         WHERE domain_id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("tie the output timestamps deterministically");
    let mapping = hashequiv::get_outhash(&mut tx, id, METHOD, "shared-output")
        .await
        .expect("read tied output reports")
        .expect("the reported output exists");
    assert_eq!(mapping.taskhash, "first-task", "identity breaks the tie");
    assert_eq!(mapping.source.as_ref(), Some(&source));

    sqlx::query(
        "UPDATE hashequiv_outhashes SET created_at = TIMESTAMPTZ '1999-01-01 00:00:00 UTC'
         WHERE domain_id = $1 AND taskhash = 'prebound-task'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .expect("make the explicit binding the oldest report by timestamp");
    assert_eq!(
        hashequiv::report(
            &mut tx,
            id,
            output("later-task", "shared-output", "unused-uni"),
        )
        .await
        .expect("report the output again"),
        "prebound-uni"
    );
    tx.commit().await.expect("publish provenance checks");
    fixture.close().await;
}

#[tokio::test]
async fn gc_skips_in_use_canonical_evidence_and_removes_only_idle_local_rows() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin GC setup");
    let id = domain(&mut setup, "local").await;
    let other = domain(&mut setup, "other").await;
    hashequiv::report(
        &mut setup,
        id,
        output("canonical-task", "shared-output", "canonical-uni"),
    )
    .await
    .expect("record canonical evidence");
    hashequiv::report(
        &mut setup,
        id,
        output("expired-task", "expired-output", "expired-uni"),
    )
    .await
    .expect("record separately collectible output");
    for (domain, task) in [(id, "touched"), (id, "at-cutoff"), (other, "other-task")] {
        hashequiv::report_equiv(&mut setup, domain, METHOD, task, "alias")
            .await
            .expect("record equivalence without output evidence");
    }
    let cutoff = OffsetDateTime::UNIX_EPOCH;
    sqlx::query(
        "UPDATE hashequiv_unihashes
         SET last_used_at = CASE WHEN taskhash = 'at-cutoff' THEN $1::timestamptz
                                 ELSE $1 - interval '1 second' END",
    )
    .bind(cutoff)
    .execute(&mut *setup)
    .await
    .expect("age all initial bindings deterministically");
    assert_eq!(
        hashequiv::touch(
            &mut setup,
            id,
            &[(METHOD, "touched")],
            hashequiv::TOUCH_INTERVAL
        )
        .await
        .expect("refresh an existing local binding"),
        1
    );
    setup.commit().await.expect("publish GC fixture");

    let mut writer = pool.begin().await.expect("begin output report");
    assert_eq!(
        hashequiv::report(
            &mut writer,
            id,
            output("new-task", "shared-output", "new-uni"),
        )
        .await
        .expect("borrow the canonical output while it is locked"),
        "canonical-uni"
    );
    let mut gc = pool
        .acquire()
        .await
        .expect("acquire independent GC session");
    assert_eq!(
        timeout(LOCK_DEADLINE, hashequiv::gc_idle(&mut gc, id, cutoff, 1))
            .await
            .expect("cleanup skips locked canonical evidence")
            .expect("prune an idle local binding"),
        1
    );
    assert!(
        hashequiv::get_outhash(&mut gc, id, METHOD, "expired-output")
            .await
            .expect("look up pruned output")
            .is_none()
    );
    assert_eq!(
        hashequiv::get(&mut gc, id, METHOD, "canonical-task")
            .await
            .expect("look up locked canonical evidence")
            .as_deref(),
        Some("canonical-uni")
    );
    writer
        .commit()
        .await
        .expect("publish report before next GC");
    assert_eq!(
        hashequiv::gc_idle(&mut gc, id, cutoff, 1)
            .await
            .expect("now prune expired original canonical evidence"),
        1
    );
    assert_eq!(
        hashequiv::gc_idle(&mut gc, id, cutoff, 1)
            .await
            .expect("respect cutoff, refresh, and domain scope"),
        0
    );
    let mapping = hashequiv::get_outhash(&mut gc, id, METHOD, "shared-output")
        .await
        .expect("read surviving output")
        .expect("the new report survives");
    assert_eq!(mapping.taskhash, "new-task");
    assert_eq!(mapping.unihash, "canonical-uni");
    assert!(
        hashequiv::get(&mut gc, other, METHOD, "other-task")
            .await
            .expect("read the untouched domain")
            .is_some()
    );
    drop(gc);
    fixture.close().await;
}

#[tokio::test]
async fn package_revisions_serialize_switches_retries_and_rollbacks() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut setup = pool.begin().await.expect("begin PR setup");
    let id = domain(&mut setup, "local").await;
    let child = domain(&mut setup, "child").await;
    set_parent(&mut setup, child, Some(id))
        .await
        .expect("attach PR trust-domain child");
    setup.commit().await.expect("publish PR trust domains");

    let mut first = pool.begin().await.expect("begin first checksum allocation");
    let mut second = pool
        .begin()
        .await
        .expect("begin competing checksum allocation");
    let holder = backend_pid(&mut first).await;
    let waiter = backend_pid(&mut second).await;
    assert_eq!(
        pr::get_pr(&mut first, id, "foo-1.0", "all", "checksum-a")
            .await
            .expect("allocate the first revision"),
        0
    );
    let competing = pr::get_pr(&mut second, id, "foo-1.0", "all", "checksum-b");
    assert_eq!(
        complete_after_release(pool, waiter, holder, first.commit(), competing)
            .await
            .expect("allocate a revision after the prior transaction commits"),
        1
    );

    let mut retry = pool.begin().await.expect("begin retry from another worker");
    let holder = backend_pid(&mut second).await;
    let retry_pid = backend_pid(&mut retry).await;
    let competing = pr::get_pr(&mut retry, id, "foo-1.0", "all", "checksum-b");
    assert_eq!(
        complete_after_release(pool, retry_pid, holder, second.commit(), competing)
            .await
            .expect("retry the just-committed checksum without incrementing"),
        1
    );
    assert_eq!(
        pr::get_pr(&mut retry, id, "foo-1.0", "all", "checksum-a")
            .await
            .expect("switch back to a historical checksum"),
        2
    );

    let mut after_rollback = pool.begin().await.expect("begin competing allocation");
    let waiter = backend_pid(&mut after_rollback).await;
    let competing = pr::get_pr(&mut after_rollback, id, "foo-1.0", "all", "checksum-c");
    assert_eq!(
        complete_after_release(pool, waiter, retry_pid, retry.rollback(), competing)
            .await
            .expect("reuse the revision abandoned by a rollback"),
        2
    );
    assert!(
        pr::test_package(&mut after_rollback, id, "foo-1.0", "all")
            .await
            .expect("find allocated package series")
    );
    assert!(
        !pr::test_package(&mut after_rollback, child, "foo-1.0", "all")
            .await
            .expect("PR reads do not follow ancestors")
    );
    for (domain, version, arch) in [
        (child, "foo-1.0", "all"),
        (id, "foo-1.0", "other-arch"),
        (id, "foo-2.0", "all"),
    ] {
        assert_eq!(
            pr::get_pr(&mut after_rollback, domain, version, arch, "checksum-b")
                .await
                .expect("allocate in an independent namespace"),
            0
        );
    }
    assert_eq!(
        pr::current_pr(&mut after_rollback, id, "foo-1.0", "all")
            .await
            .expect("child writes leave the parent series unchanged"),
        Some(("checksum-c".into(), 2))
    );
    after_rollback
        .commit()
        .await
        .expect("publish independent allocations");
    fixture.close().await;
}

#[tokio::test]
async fn package_revision_predictions_do_not_consume_values_and_history_returns_latest_match() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = committed_domain(pool).await;
    let mut tx = pool.begin().await.expect("begin empty-series prediction");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("restrict the transaction to reads");
    assert_eq!(
        pr::predict_pr(&mut tx, id, "foo-1.0", "all", "A")
            .await
            .expect("predict on an empty series"),
        0
    );
    assert!(pr_history(&mut tx, id).await.is_empty());
    tx.commit().await.expect("end empty-series prediction");

    let mut tx = pool.begin().await.expect("begin checksum switches");
    for (checksum, value) in [("A", 0), ("B", 1), ("A", 2), ("A", 2)] {
        assert_eq!(
            pr::get_pr(&mut tx, id, "foo-1.0", "all", checksum)
                .await
                .expect("allocate or retry"),
            value
        );
        if value == 1 {
            assert_pr_history_lookups(&mut tx, id, 0, 1).await;
        }
    }
    tx.commit().await.expect("publish checksum switches");

    let mut tx = pool.begin().await.expect("begin repeated predictions");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("restrict the transaction to reads");
    assert_pr_history_lookups(&mut tx, id, 2, 2).await;
    for (checksum, value) in [("B", 3), ("A", 2), ("B", 3)] {
        assert_eq!(
            pr::predict_pr(&mut tx, id, "foo-1.0", "all", checksum)
                .await
                .expect("predict without allocating"),
            value
        );
    }
    assert_eq!(
        pr_history(&mut tx, id).await,
        [("A".into(), 0), ("B".into(), 1), ("A".into(), 2)]
    );
    assert_eq!(
        pr::current_pr(&mut tx, id, "foo-1.0", "all")
            .await
            .expect("read unchanged current checksum and revision"),
        Some(("A".into(), 2))
    );
    tx.commit().await.expect("end repeated predictions");

    let mut tx = pool.begin().await.expect("begin real allocation");
    assert_eq!(
        pr::get_pr(&mut tx, id, "foo-1.0", "all", "B")
            .await
            .expect("allocate the predicted revision"),
        3
    );
    tx.commit().await.expect("publish the allocated revision");
    fixture.close().await;
}

#[tokio::test]
async fn exhausted_package_revision_allows_retry_but_not_switch() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = committed_domain(pool).await;
    let mut tx = pool.begin().await.expect("begin exhaustion fixture");
    sqlx::query(
        "INSERT INTO yocto_pr_values (domain_id, version, pkgarch, checksum, value)
         VALUES ($1, 'foo-1.0', 'all', 'A', $2)",
    )
    .bind(id)
    .bind(i64::MAX)
    .execute(&mut *tx)
    .await
    .expect("seed an exhausted PR sequence");
    assert_eq!(
        pr::predict_pr(&mut tx, id, "foo-1.0", "all", "A")
            .await
            .expect("predict a retry at the high water mark"),
        i64::MAX
    );
    assert_eq!(
        pr::get_pr(&mut tx, id, "foo-1.0", "all", "A")
            .await
            .expect("retry at the high water mark"),
        i64::MAX
    );
    assert!(matches!(
        pr::predict_pr(&mut tx, id, "foo-1.0", "all", "B").await,
        Err(AllocationError::Exhausted)
    ));
    assert!(matches!(
        pr::get_pr(&mut tx, id, "foo-1.0", "all", "B").await,
        Err(AllocationError::Exhausted)
    ));
    assert_eq!(pr_history(&mut tx, id).await, [("A".into(), i64::MAX)]);
    tx.commit().await.expect("publish the exhausted sequence");
    fixture.close().await;
}

#[tokio::test]
async fn package_revision_history_upgrade_preserves_rows_and_continues_each_series() {
    static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
    let fixture = TestDb::empty().await;
    let pool = fixture.db().pool();
    MIGRATOR
        .run_to(20261225041515, pool)
        .await
        .expect("install the last schema with checksum uniqueness");

    let mut tx = pool.begin().await.expect("begin legacy setup");
    let first = domain(&mut tx, "first").await;
    let second = domain(&mut tx, "second").await;
    sqlx::query(
        "INSERT INTO yocto_pr_values (domain_id, version, pkgarch, checksum, value)
         VALUES ($1, 'foo-1.0', 'all', 'A', 4), ($1, 'foo-1.0', 'all', 'B', 7),
                ($2, 'foo-1.0', 'all', 'A', 11)",
    )
    .bind(first)
    .bind(second)
    .execute(&mut *tx)
    .await
    .expect("seed legacy sequences at nonzero revisions");
    tx.commit().await.expect("publish legacy sequences");

    MIGRATOR
        .run_to(20261225155107, pool)
        .await
        .expect("migrate to append-only PR history");
    let mut tx = pool.begin().await.expect("begin post-upgrade writes");
    assert_eq!(
        pr_history(&mut tx, first).await,
        [("A".into(), 4), ("B".into(), 7)]
    );
    assert_eq!(pr_history(&mut tx, second).await, [("A".into(), 11)]);
    for (domain, checksum, value) in [(first, "B", 7), (first, "A", 8), (second, "B", 12)] {
        assert_eq!(
            pr::get_pr(&mut tx, domain, "foo-1.0", "all", checksum)
                .await
                .expect("continue from the legacy high water mark"),
            value
        );
    }
    let mut reader = pool.acquire().await.expect("acquire a separate reader");
    tx.commit().await.expect("publish the post-upgrade writes");
    assert_eq!(
        pr_history(&mut reader, first).await,
        [("A".into(), 4), ("B".into(), 7), ("A".into(), 8)]
    );
    assert_eq!(
        pr_history(&mut reader, second).await,
        [("A".into(), 11), ("B".into(), 12)]
    );
    drop(reader);
    fixture.close().await;
}

async fn pr_history(conn: &mut sqlx::PgConnection, domain: i64) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT checksum, value FROM yocto_pr_values
         WHERE domain_id = $1 AND version = 'foo-1.0' AND pkgarch = 'all'
         ORDER BY value",
    )
    .bind(domain)
    .fetch_all(conn)
    .await
    .expect("read the full stored PR history")
}

async fn assert_pr_history_lookups(
    conn: &mut sqlx::PgConnection,
    domain: i64,
    latest_a: i64,
    max_value: i64,
) {
    for (checksum, value) in [("A", Some(latest_a)), ("B", Some(1)), ("C", None)] {
        assert_eq!(
            pr::test_pr(conn, domain, "foo-1.0", "all", checksum)
                .await
                .expect("look up the latest historical match without allocating"),
            value
        );
    }
    assert_eq!(
        pr::max_package_pr(conn, domain, "foo-1.0", "all")
            .await
            .expect("read the series maximum"),
        Some(max_value)
    );
}

#[tokio::test]
async fn serialized_writes_reject_transaction_isolation_without_fresh_snapshots() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = committed_domain(pool).await;
    let mut tx = pool.begin().await.expect("begin snapshot transaction");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .expect("choose repeatable read");
    assert!(matches!(
        hashequiv::report(&mut tx, id, output("task", "output", "uni")).await,
        Err(ReportError::RequiresReadCommitted)
    ));
    assert!(matches!(
        pr::get_pr(&mut tx, id, "foo-1.0", "all", "checksum").await,
        Err(AllocationError::RequiresReadCommitted)
    ));
    tx.rollback().await.expect("end the snapshot transaction");
    fixture.close().await;
}

async fn assert_output_mapping(
    tx: &mut PgTransaction<'_>,
    mapping: &hashequiv::OutputMapping,
    domain_id: i64,
    report: OutputReport<'_>,
) {
    let stored: (i64, OffsetDateTime) = sqlx::query_as(
        "SELECT id, created_at FROM hashequiv_outhashes
         WHERE domain_id = $1 AND method = $2 AND taskhash = $3 AND outhash = $4",
    )
    .bind(domain_id)
    .bind(report.method)
    .bind(report.taskhash)
    .bind(report.outhash)
    .fetch_one(&mut **tx)
    .await
    .expect("read the stored output identity and timestamp");
    assert_eq!(mapping.id, stored.0);
    assert_eq!(mapping.created_at, stored.1);
    assert_eq!(mapping.domain_id, domain_id);
    assert_eq!(mapping.taskhash, report.taskhash);
    assert_eq!(mapping.outhash, report.outhash);
    assert_eq!(mapping.unihash, report.unihash);
    assert_eq!(mapping.source.as_ref(), report.source);
}

fn output<'a>(taskhash: &'a str, outhash: &'a str, unihash: &'a str) -> OutputReport<'a> {
    OutputReport {
        method: METHOD,
        taskhash,
        outhash,
        unihash,
        source: None,
    }
}

async fn domain(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    create_domain(tx, name, None)
        .await
        .expect("register fixture domain")
        .id
}

async fn committed_domain(pool: &PgPool) -> i64 {
    let mut tx = pool.begin().await.expect("begin domain setup");
    let id = domain(&mut tx, "local").await;
    tx.commit().await.expect("publish fixture domain");
    id
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("read backend PID")
}

async fn complete_after_release<T: Debug>(
    pool: &PgPool,
    waiter: i32,
    holder: i32,
    release: impl Future<Output = Result<(), sqlx::Error>>,
    competing: impl Future<Output = T>,
) -> T {
    tokio::pin!(competing);
    tokio::select! {
        result = &mut competing => {
            panic!("competing write finished before the lock was released: {result:?}");
        }
        () = wait_for_blocker(pool, waiter, holder) => {
            release.await.expect("release the transaction lock");
        }
    }
    timeout(LOCK_DEADLINE, competing)
        .await
        .expect("competing write completes after the lock is released")
}

async fn wait_for_blocker(pool: &PgPool, waiter: i32, holder: i32) {
    timeout(LOCK_DEADLINE, async {
        let mut observer = pool.acquire().await.expect("acquire lock observer");
        loop {
            let blocked = sqlx::query_scalar::<_, bool>("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(holder)
                .bind(waiter)
                .fetch_one(&mut *observer)
                .await
                .expect("inspect blockers of the competing write");
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("competing write waits for the first transaction");
}
