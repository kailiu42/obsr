use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use obsr_bbserv::{Access, Error, Limits, Protocol, Server, SessionAccess};
use obsr_db::testing::TestDb;
use obsr_db::yocto::domains::{create_domain, set_parent};
use obsr_db::yocto::hashequiv;
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestCaseResult, TestRunner};
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const METHOD: &str = "oe.hash";
const HASH: &[u8] = b"OEHASHEQUIV 1.1\n\n";
const PR: &[u8] = b"PRSERVICE 1.0\n\n";
const DEADLINE: Duration = Duration::from_secs(5);
const VERSION: &str = "fixture-1.0";
const ARCH: &str = "all";

struct Wire {
    client: BufReader<DuplexStream>,
    session: JoinHandle<Result<(), Error>>,
}

impl Wire {
    async fn open(server: &Arc<Server>, id: i64, access: Access, handshake: &[u8]) -> Self {
        Self::open_with(server, SessionAccess::new(id, access), handshake).await
    }

    async fn open_with(server: &Arc<Server>, access: SessionAccess, handshake: &[u8]) -> Self {
        let (client, stream) = duplex(8192);
        let server = Arc::clone(server);
        let session = tokio::spawn(async move { server.serve(stream, access).await });
        let mut client = BufReader::new(client);
        client
            .write_all(handshake)
            .await
            .expect("send BitBake handshake");
        Self { client, session }
    }

    async fn send(&mut self, request: Value) {
        let mut frame = serde_json::to_vec(&request).expect("encode BitBake request");
        frame.push(b'\n');
        self.send_frame(&frame).await;
    }

    async fn send_frame(&mut self, frame: &[u8]) {
        timeout(DEADLINE, self.client.write_all(frame))
            .await
            .expect("request write deadline")
            .expect("write BitBake request");
    }

    async fn receive_line(&mut self) -> String {
        let mut line = String::new();
        timeout(DEADLINE, self.client.read_line(&mut line))
            .await
            .expect("response read deadline")
            .expect("read BitBake response");
        line
    }

    async fn receive(&mut self) -> Value {
        let line = self.receive_line().await;
        assert!(
            !line.is_empty(),
            "unexpected EOF instead of BitBake response"
        );
        serde_json::from_str(&line).expect("decode BitBake response")
    }

    async fn call(&mut self, request: Value) -> Value {
        self.send(request).await;
        self.receive().await
    }

    async fn disconnect(self) -> Result<(), Error> {
        drop(self.client);
        timeout(DEADLINE, self.session)
            .await
            .expect("session exits after disconnect")
            .expect("session does not panic")
    }
}

fn server(pool: &PgPool) -> Arc<Server> {
    Arc::new(Server::new(pool.clone(), Limits::default()))
}

async fn domain(pool: &PgPool, name: &str, parent: Option<i64>) -> i64 {
    let mut tx = pool.begin().await.expect("begin domain setup");
    let id = create_domain(&mut tx, name, None)
        .await
        .expect("create test domain")
        .id;
    if let Some(parent) = parent {
        set_parent(&mut tx, id, Some(parent))
            .await
            .expect("attach test domain to parent");
    }
    tx.commit().await.expect("commit domain setup");
    id
}

fn digest(value: u32) -> String {
    format!("{value:064x}")
}

fn hash_get(task: &str, all: bool) -> Value {
    json!({"get": {"method": METHOD, "taskhash": task, "all": all}})
}

fn output_get(output: &str) -> Value {
    json!({"get-outhash": {"method": METHOD, "taskhash": "lookup", "outhash": output}})
}

fn equiv(task: &str, uni: &str) -> Value {
    json!({"report-equiv": {"method": METHOD, "taskhash": task, "unihash": uni}})
}

fn report(task: &str, output: &str, uni: &str, owner: &str) -> Value {
    json!({"report": {
        "method": METHOD, "taskhash": task, "outhash": output, "unihash": uni,
        "owner": owner, "PN": "hello", "PV": "1.0", "PR": "r0", "task": "do_compile",
        "outhash_siginfo": "fixture siginfo",
    }})
}

fn binding(task: &str, uni: &str) -> Value {
    json!({"method": METHOD, "taskhash": task, "unihash": uni})
}

fn assert_details(reply: &Value, task: &str, output: &str, uni: &str, owner: &str) {
    for (key, expected) in [
        ("method", METHOD),
        ("taskhash", task),
        ("outhash", output),
        ("unihash", uni),
        ("owner", owner),
        ("PN", "hello"),
        ("PV", "1.0"),
        ("PR", "r0"),
        ("task", "do_compile"),
        ("outhash_siginfo", "fixture siginfo"),
    ] {
        assert_eq!(reply[key], expected, "wire field {key}: {reply}");
    }
}

async fn storage_snapshot(pool: &PgPool) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_array(
            (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.domain_id, u.method, u.taskhash)
             FROM hashequiv_unihashes u),
            (SELECT jsonb_agg(to_jsonb(o) ORDER BY o.id) FROM hashequiv_outhashes o),
            (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.domain_id, p.version, p.pkgarch, p.value)
             FROM yocto_pr_values p)
        )",
    )
    .fetch_one(pool)
    .await
    .expect("snapshot rows and retention timestamps")
}

#[tokio::test]
async fn hash_ancestry_and_read_only_wire_access() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let root_id = domain(pool, "root", None).await;
    let branch_id = domain(pool, "branch", Some(root_id)).await;
    let leaf_id = domain(pool, "leaf", Some(branch_id)).await;
    let sibling_id = domain(pool, "sibling", Some(branch_id)).await;
    let server = server(pool);
    let mut root = Wire::open(&server, root_id, Access::ReadWrite, HASH).await;
    let mut branch = Wire::open(&server, branch_id, Access::ReadWrite, HASH).await;
    let mut sibling = Wire::open(&server, sibling_id, Access::ReadWrite, HASH).await;
    let mut leaf = Wire::open(&server, leaf_id, Access::ReadWrite, HASH).await;

    let [task, output, root_uni, branch_uni, sibling_uni, leaf_uni] =
        [1, 2, 3, 4, 5, 6].map(digest);
    let [root_task, root_only, private_task, private_output] = [7, 8, 9, 10].map(digest);
    let [proposal, unknown_task, unknown_output] = [11, 12, 13].map(digest);
    for (wire, uni, owner) in [
        (&mut root, &root_uni, "root"),
        (&mut branch, &branch_uni, "branch"),
        (&mut sibling, &sibling_uni, "sibling"),
    ] {
        assert_eq!(
            wire.call(report(&task, &output, uni, owner)).await,
            binding(&task, uni)
        );
    }
    assert_eq!(
        root.call(equiv(&root_task, &root_only)).await,
        binding(&root_task, &root_only)
    );
    assert_eq!(
        sibling
            .call(report(
                &private_task,
                &private_output,
                &sibling_uni,
                "sibling",
            ))
            .await,
        binding(&private_task, &sibling_uni)
    );

    assert_eq!(
        leaf.call(hash_get(&task, false)).await,
        binding(&task, &branch_uni)
    );
    assert_eq!(
        leaf.call(hash_get(&root_task, false)).await,
        binding(&root_task, &root_only)
    );
    assert_eq!(
        leaf.call(equiv(&task, &leaf_uni)).await,
        binding(&task, &leaf_uni)
    );

    // Make accidental retention refreshes unmistakable, independent of clock resolution.
    sqlx::query("UPDATE hashequiv_unihashes SET last_used_at = '2000-01-01 00:00:00 UTC'")
        .execute(pool)
        .await
        .expect("age all test bindings");
    let before = storage_snapshot(pool).await;
    let mut ro = Wire::open(&server, leaf_id, Access::ReadOnly, HASH).await;
    assert_eq!(
        ro.call(hash_get(&task, false)).await,
        binding(&task, &leaf_uni)
    );
    assert_details(
        &ro.call(hash_get(&task, true)).await,
        &task,
        &output,
        &branch_uni,
        "branch",
    );
    assert_details(
        &ro.call(output_get(&output)).await,
        &task,
        &output,
        &branch_uni,
        "branch",
    );
    assert!(ro.call(hash_get(&private_task, false)).await.is_null());
    assert!(ro.call(output_get(&private_output)).await.is_null());
    assert_eq!(
        ro.call(report(&unknown_task, &output, &proposal, "ignored"))
            .await,
        binding(&unknown_task, &branch_uni)
    );
    assert_eq!(
        ro.call(report(&task, &unknown_output, &proposal, "ignored"))
            .await,
        binding(&task, &proposal)
    );
    assert_eq!(ro.call(json!({"get-stream": null})).await, "ok");
    ro.send_frame(format!("{METHOD} {task}\n").as_bytes()).await;
    assert_eq!(ro.receive_line().await.trim_end(), leaf_uni);
    ro.send_frame(b"END\n").await;
    assert_eq!(ro.receive_line().await, "ok\n");
    let denied = ro.call(equiv(&task, &proposal)).await;
    assert!(denied["invoke-error"]["message"].is_string(), "{denied}");
    assert!(matches!(ro.disconnect().await, Err(Error::Protocol(_))));
    assert_eq!(
        storage_snapshot(pool).await,
        before,
        "read-only hash wire access changed storage"
    );

    assert_eq!(
        leaf.call(report(&task, &output, &proposal, "leaf")).await,
        binding(&task, &leaf_uni)
    );
    assert_details(
        &leaf.call(output_get(&output)).await,
        &task,
        &output,
        &leaf_uni,
        "leaf",
    );
    assert_details(
        &branch.call(output_get(&output)).await,
        &task,
        &output,
        &branch_uni,
        "branch",
    );
    assert_details(
        &sibling.call(output_get(&output)).await,
        &task,
        &output,
        &sibling_uni,
        "sibling",
    );
    for wire in [root, branch, leaf, sibling] {
        wire.disconnect().await.expect("close hash session");
    }
    fixture.close().await;
}

#[tokio::test]
async fn writable_lookups_refresh_local_retention() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let root_id = domain(pool, "root", None).await;
    let leaf_id = domain(pool, "leaf", Some(root_id)).await;
    let server = server(pool);
    let mut root = Wire::open(&server, root_id, Access::ReadWrite, HASH).await;
    let mut leaf = Wire::open(&server, leaf_id, Access::ReadWrite, HASH).await;
    let uni = digest(1);
    assert_eq!(
        root.call(equiv("ancestor", &uni)).await,
        binding("ancestor", &uni)
    );
    root.disconnect().await.expect("close ancestor session");
    for task in ["plain", "batch", "end", "eof"] {
        assert_eq!(leaf.call(equiv(task, &uni)).await, binding(task, &uni));
    }
    for (task, output) in [("detailed", "details-out"), ("idle", "idle-out")] {
        assert_eq!(
            leaf.call(report(task, output, &uni, "leaf")).await,
            binding(task, &uni)
        );
    }
    sqlx::query("UPDATE hashequiv_unihashes SET last_used_at = '2000-01-01 00:00:00 UTC'")
        .execute(pool)
        .await
        .expect("age all test bindings");

    assert_eq!(
        leaf.call(hash_get("plain", false)).await,
        binding("plain", &uni)
    );
    assert_details(
        &leaf.call(hash_get("detailed", true)).await,
        "detailed",
        "details-out",
        &uni,
        "leaf",
    );
    assert_details(
        &leaf.call(output_get("idle-out")).await,
        "idle",
        "idle-out",
        &uni,
        "leaf",
    );
    assert_eq!(
        leaf.call(hash_get("ancestor", false)).await,
        binding("ancestor", &uni)
    );
    assert!(leaf.call(hash_get("missing", false)).await.is_null());
    assert_eq!(leaf.call(json!({"get-stream": null})).await, "ok");
    let cutoff = sqlx::query_scalar("SELECT now() - interval '1 day'")
        .fetch_one(pool)
        .await
        .expect("choose GC cutoff");
    let refreshed = |task: &'static str| {
        sqlx::query_scalar::<_, bool>(
            "SELECT last_used_at >= $2 FROM hashequiv_unihashes
             WHERE domain_id = $1 AND method = $3 AND taskhash = $4",
        )
        .bind(leaf_id)
        .bind(cutoff)
        .bind(METHOD)
        .bind(task)
        .fetch_one(pool)
    };
    let batch_line = format!("{METHOD} batch\n");
    for _ in 0..127 {
        leaf.send_frame(batch_line.as_bytes()).await;
        assert_eq!(leaf.receive_line().await.trim_end(), uni);
    }
    // A miss lets the previous response's post-write work finish without
    // adding a refresh key itself.
    let miss_line = format!("{METHOD} missing\n");
    leaf.send_frame(miss_line.as_bytes()).await;
    assert_eq!(leaf.receive_line().await, "\n");
    assert!(!refreshed("batch").await.expect("inspect partial batch"));
    leaf.send_frame(batch_line.as_bytes()).await;
    assert_eq!(leaf.receive_line().await.trim_end(), uni);
    leaf.send_frame(miss_line.as_bytes()).await;
    assert_eq!(leaf.receive_line().await, "\n");
    assert!(refreshed("batch").await.expect("inspect full batch"));

    leaf.send_frame(format!("{METHOD} end\n").as_bytes()).await;
    assert_eq!(leaf.receive_line().await.trim_end(), uni);
    leaf.send_frame(b"END\n").await;
    assert_eq!(leaf.receive_line().await, "ok\n");
    assert_eq!(leaf.call(json!({"get-stream": null})).await, "ok");
    assert!(refreshed("end").await.expect("inspect stream end flush"));
    leaf.send_frame(format!("{METHOD} eof\n").as_bytes()).await;
    assert_eq!(leaf.receive_line().await.trim_end(), uni);
    leaf.disconnect().await.expect("flush on clean EOF");

    let mut tx = pool.begin().await.expect("begin GC");
    assert_eq!(
        hashequiv::gc_idle(&mut tx, leaf_id, cutoff, 100)
            .await
            .expect("collect stale bindings"),
        1
    );
    tx.commit().await.expect("commit GC");
    let survivors: Vec<String> = sqlx::query_scalar(
        "SELECT taskhash FROM hashequiv_unihashes WHERE domain_id = $1 ORDER BY taskhash",
    )
    .bind(leaf_id)
    .fetch_all(pool)
    .await
    .expect("read surviving bindings");
    assert_eq!(survivors, ["batch", "detailed", "end", "eof", "plain"]);
    let ancestor_unchanged: bool = sqlx::query_scalar(
        "SELECT last_used_at = '2000-01-01 00:00:00 UTC' FROM hashequiv_unihashes
         WHERE domain_id = $1 AND method = $2 AND taskhash = 'ancestor'",
    )
    .bind(root_id)
    .bind(METHOD)
    .fetch_one(pool)
    .await
    .expect("inspect ancestor binding");
    assert!(ancestor_unchanged);
    fixture.close().await;
}

async fn release_after_contended_writes(pool: &PgPool, lock: PgTransaction<'_>) {
    // Holding a conflicting table lock lets us establish overlap in PostgreSQL,
    // rather than just scheduling requests that might execute one after another.
    timeout(DEADLINE, async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT count(DISTINCT pid) >= 2 FROM pg_locks
                 WHERE NOT granted AND database = (
                     SELECT oid FROM pg_database WHERE datname = current_database()
                 )",
            )
            .fetch_one(pool)
            .await
            .expect("observe blocked database writers");
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("concurrent wire requests reach PostgreSQL");
    lock.commit().await.expect("release conflicting table lock");
}

#[tokio::test]
async fn concurrent_hash_reports_converge_and_survive_a_lost_reply() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let id = domain(pool, "local", None).await;
    let server = server(pool);
    let output = digest(1);
    let contenders = [(2, 12, "a"), (3, 13, "b"), (4, 14, "c")];

    let mut lock = pool.begin().await.expect("begin lock transaction");
    sqlx::query("LOCK TABLE hashequiv_unihashes IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .expect("temporarily hold off hash writers");
    let mut sessions = Vec::new();
    for (task, proposed, owner) in contenders {
        let mut wire = Wire::open(&server, id, Access::ReadWrite, HASH).await;
        wire.send(report(&digest(task), &output, &digest(proposed), owner))
            .await;
        sessions.push(wire);
    }
    release_after_contended_writes(pool, lock).await;

    let mut observer = Wire::open(&server, id, Access::ReadWrite, HASH).await;
    let mut replies = Vec::new();
    for mut wire in sessions {
        replies.push(wire.receive().await);
        wire.disconnect().await.expect("close hash report session");
    }
    let canonical = observer.call(output_get(&output)).await;
    let (winner, proposed, owner) = contenders
        .into_iter()
        .find(|&(task, _, _)| canonical["taskhash"] == digest(task))
        .expect("oldest output report must be one of the contenders");
    let uni = digest(proposed);
    assert_details(&canonical, &digest(winner), &output, &uni, owner);
    for ((task, _, _), reply) in contenders.into_iter().zip(replies) {
        let task = digest(task);
        assert_eq!(reply, binding(&task, &uni));
        assert_eq!(observer.call(hash_get(&task, false)).await, reply);
    }

    let [task, proposed, retry_proposal, retry_output] = [5, 15, 16, 17].map(digest);
    let mut lost = Wire::open(&server, id, Access::ReadWrite, HASH).await;
    lost.send(report(&task, &retry_output, &proposed, "original"))
        .await;
    // Drop the client before reading the response, regardless of whether the
    // server has already written it into the now-abandoned transport buffer.
    let _ = lost.disconnect().await;
    assert_eq!(
        observer.call(hash_get(&task, false)).await,
        binding(&task, &proposed),
        "the first report committed despite the lost response"
    );
    assert_eq!(
        observer
            .call(report(&task, &retry_output, &retry_proposal, "retry"))
            .await,
        binding(&task, &proposed)
    );
    assert_details(
        &observer.call(output_get(&retry_output)).await,
        &task,
        &retry_output,
        &proposed,
        "original",
    );
    observer.disconnect().await.expect("close hash observer");
    fixture.close().await;
}

fn pr_request(command: &str, version: &str, arch: &str, checksum: &str) -> Value {
    json!({(command): {"version": version, "pkgarch": arch, "checksum": checksum}})
}

#[tokio::test]
async fn restricted_sessions_follow_only_admitted_ancestors_after_reparenting() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let approved = domain(pool, "approved", None).await;
    let unapproved = domain(pool, "unapproved", None).await;
    let branch = domain(pool, "branch", Some(approved)).await;
    let leaf = domain(pool, "leaf", Some(branch)).await;
    let server = server(pool);
    let pr = |command| pr_request(command, VERSION, ARCH, "checksum");
    for (id, unihash) in [(approved, "approved-uni"), (unapproved, "unapproved-uni")] {
        let mut hash = Wire::open(&server, id, Access::ReadWrite, HASH).await;
        assert_eq!(
            hash.call(report("task", "output", unihash, unihash)).await,
            binding("task", unihash)
        );
        hash.disconnect().await.expect("close hash setup session");
        let mut revisions = Wire::open(&server, id, Access::ReadWrite, PR).await;
        assert_eq!(revisions.call(pr("get-pr")).await, json!({"value": 0}));
        revisions
            .disconnect()
            .await
            .expect("close PR setup session");
    }
    let restricted = |access, protocol| {
        SessionAccess::restricted(leaf, access, vec![branch, approved], protocol)
    };
    let hash_access = restricted(Access::ReadOnly, Protocol::Hash);
    let pr_access = restricted(Access::ReadOnly, Protocol::Pr);
    let mut get_stream = Wire::open_with(&server, hash_access.clone(), HASH).await;
    let mut exists_stream = Wire::open_with(&server, hash_access.clone(), HASH).await;
    assert_eq!(get_stream.call(json!({"get-stream": {}})).await, "ok");
    get_stream.send_frame(b"oe.hash task\n").await;
    assert_eq!(get_stream.receive_line().await, "approved-uni\n");
    assert_eq!(exists_stream.call(json!({"exists-stream": {}})).await, "ok");

    let mut hash_reads = Vec::new();
    for request in [
        hash_get("task", false),
        hash_get("task", true),
        output_get("output"),
        report("other-task", "output", "proposal", "leaf"),
    ] {
        let mut wire = Wire::open_with(&server, hash_access.clone(), HASH).await;
        assert_eq!(wire.call(json!({"ping": {}})).await, json!({"alive": true}));
        hash_reads.push((wire, request));
    }
    let mut pr_reads = Vec::new();
    for command in ["get-pr", "test-pr", "test-package", "max-package-pr"] {
        let mut wire = Wire::open_with(&server, pr_access.clone(), PR).await;
        assert_eq!(wire.call(pr("test-pr")).await, json!({"value": 0}));
        pr_reads.push((wire, pr(command)));
    }
    let mut hash_writer =
        Wire::open_with(&server, restricted(Access::ReadWrite, Protocol::Hash), HASH).await;
    let mut pr_writer =
        Wire::open_with(&server, restricted(Access::ReadWrite, Protocol::Pr), PR).await;

    // Keep the leaf's immediate parent unchanged. Losing an admitted
    // grandparent is safe, but adding an unadmitted one is not.
    for parent in [None, Some(unapproved)] {
        let mut tx = pool.begin().await.expect("begin ancestry change");
        set_parent(&mut tx, branch, parent)
            .await
            .expect("reparent branch");
        tx.commit().await.expect("commit ancestry change");
        if parent.is_none() {
            get_stream.send_frame(b"oe.hash task\n").await;
            assert_eq!(get_stream.receive_line().await, "\n");
            exists_stream.send_frame(b"approved-uni\n").await;
            assert_eq!(exists_stream.receive_line().await, "false\n");
            assert_eq!(
                pr_reads[0].0.call(pr("test-pr")).await,
                json!({"value": null})
            );
        }
    }

    for (mut wire, request) in hash_reads.into_iter().chain(pr_reads) {
        assert_eq!(
            wire.call(request).await,
            json!({"invoke-error": {"message": "session ancestry changed"}})
        );
        assert!(wire.receive_line().await.is_empty());
        assert!(matches!(wire.disconnect().await, Err(Error::Protocol(_))));
    }
    for (mut wire, request) in [
        (get_stream, &b"oe.hash task\n"[..]),
        (exists_stream, &b"unapproved-uni\n"[..]),
    ] {
        wire.send_frame(request).await;
        assert!(wire.receive_line().await.is_empty());
        assert!(matches!(
            wire.disconnect().await,
            Err(Error::Protocol("session ancestry changed"))
        ));
    }

    assert_eq!(
        hash_writer.call(equiv("task", "leaf-uni")).await,
        binding("task", "leaf-uni")
    );
    assert_eq!(
        hash_writer
            .call(report("report", "output", "local", "leaf"))
            .await,
        binding("report", "local")
    );
    assert_eq!(pr_writer.call(pr("get-pr")).await, json!({"value": 0}));
    hash_writer.disconnect().await.expect("close hash writer");
    pr_writer.disconnect().await.expect("close PR writer");
    fixture.close().await;
}

#[tokio::test]
async fn pr_allocations_are_monotonic_durable_and_local_to_each_series() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let parent_id = domain(pool, "parent", None).await;
    let id = domain(pool, "local", Some(parent_id)).await;
    let sibling_id = domain(pool, "sibling", Some(parent_id)).await;
    let server = server(pool);
    let mut parent = Wire::open(&server, parent_id, Access::ReadWrite, PR).await;
    let mut local = Wire::open(&server, id, Access::ReadWrite, PR).await;
    let mut sibling = Wire::open(&server, sibling_id, Access::ReadWrite, PR).await;
    let get = |checksum| pr_request("get-pr", VERSION, ARCH, checksum);
    let test = |checksum| pr_request("test-pr", VERSION, ARCH, checksum);
    let max = || json!({"max-package-pr": {"version": VERSION, "pkgarch": ARCH}});
    assert_eq!(parent.call(get("parent-first")).await, json!({"value": 0}));
    assert_eq!(parent.call(get("shared")).await, json!({"value": 1}));
    assert_eq!(local.call(test("shared")).await, json!({"value": 1}));
    assert_eq!(local.call(max()).await, json!({"value": 1}));
    let mut ro = Wire::open(&server, id, Access::ReadOnly, PR).await;
    assert_eq!(ro.call(get("shared")).await, json!({"value": 1}));
    assert_eq!(ro.call(get("parent-first")).await, json!({"value": 2}));

    let mut lock = pool.begin().await.expect("begin lock transaction");
    sqlx::query("LOCK TABLE yocto_pr_values IN SHARE MODE")
        .execute(&mut *lock)
        .await
        .expect("temporarily hold off revision allocators");
    let mut sessions = Vec::new();
    for checksum in ["shared", "local-only", "third"] {
        let mut wire = Wire::open(&server, id, Access::ReadWrite, PR).await;
        wire.send(get(checksum)).await;
        sessions.push((checksum, wire));
    }
    release_after_contended_writes(pool, lock).await;

    let mut revisions = BTreeMap::new();
    for (checksum, mut wire) in sessions {
        let reply = wire.receive().await;
        let value = reply["value"].as_i64().expect("numeric allocated revision");
        revisions.insert(checksum, value);
        wire.disconnect().await.expect("close allocation session");
    }
    let mut allocated: Vec<_> = revisions.values().copied().collect();
    allocated.sort_unstable();
    assert_eq!(allocated, [0, 1, 2]);
    assert_eq!(
        sibling.call(test("local-only")).await,
        json!({"value": null})
    );
    assert_eq!(sibling.call(get("local-only")).await, json!({"value": 0}));
    for (version, arch) in [(VERSION, "arm"), ("fixture-2.0", ARCH)] {
        assert_eq!(
            local
                .call(pr_request("get-pr", version, arch, "local-only"))
                .await,
            json!({"value": 0})
        );
    }

    let mut lost = Wire::open(&server, id, Access::ReadWrite, PR).await;
    lost.send(get("lost-reply")).await;
    let _ = lost.disconnect().await;
    assert_eq!(
        local.call(test("lost-reply")).await,
        json!({"value": 3}),
        "revision committed despite the lost response"
    );
    assert_eq!(local.call(get("lost-reply")).await, json!({"value": 3}));

    let before = storage_snapshot(pool).await;
    assert_eq!(
        ro.call(test("shared")).await,
        json!({"value": revisions["shared"]})
    );
    assert_eq!(ro.call(max()).await, json!({"value": 3}));
    assert_eq!(ro.call(get("lost-reply")).await, json!({"value": 3}));
    assert_eq!(ro.call(get("shared")).await, json!({"value": 4}));
    assert_eq!(ro.call(get("parent-first")).await, json!({"value": 4}));
    assert_eq!(ro.call(get("never-seen")).await, json!({"value": 4}));
    assert_eq!(ro.call(test("never-seen")).await, json!({"value": null}));
    ro.disconnect().await.expect("close read-only PR session");
    assert_eq!(
        storage_snapshot(pool).await,
        before,
        "read-only PR wire access changed storage"
    );

    assert_eq!(local.call(get("parent-first")).await, json!({"value": 4}));
    assert_eq!(local.call(test("parent-first")).await, json!({"value": 4}));
    assert_eq!(
        sibling.call(test("parent-first")).await,
        json!({"value": 0})
    );
    for (checksum, value) in revisions {
        assert_eq!(local.call(test(checksum)).await, json!({"value": value}));
    }
    assert_eq!(local.call(get("lost-reply")).await, json!({"value": 5}));
    assert_eq!(local.call(get("lost-reply")).await, json!({"value": 5}));
    for wire in [parent, local, sibling] {
        wire.disconnect().await.expect("close PR session");
    }
    fixture.close().await;
}

#[derive(Clone, Copy, Debug)]
enum HashStep {
    Equiv { task: u8, proposed: u8 },
    Output { task: u8, output: u8, proposed: u8 },
}

async fn hash_workload(wire: &mut Wire, steps: Vec<HashStep>) -> TestCaseResult {
    let mut tasks = [None; 4];
    let mut outputs = [None; 3];
    let task_hash = |key: u8| digest(u32::from(key) + 100);
    let output_hash = |key: u8| digest(u32::from(key) + 200);
    let uni_hash = |key: u8| digest(u32::from(key) + 300);
    for step in steps {
        let (task, expected, request) = match step {
            HashStep::Equiv { task, proposed } => {
                let uni = *tasks[usize::from(task)].get_or_insert(proposed);
                (task, uni, equiv(&task_hash(task), &uni_hash(proposed)))
            }
            HashStep::Output {
                task,
                output,
                proposed,
            } => {
                let canonical = &mut outputs[usize::from(output)];
                let candidate = canonical.map_or(proposed, |(_, uni)| uni);
                let uni = *tasks[usize::from(task)].get_or_insert(candidate);
                canonical.get_or_insert((task, uni));
                let request = report(
                    &task_hash(task),
                    &output_hash(output),
                    &uni_hash(proposed),
                    "model",
                );
                (task, uni, request)
            }
        };
        prop_assert_eq!(
            wire.call(request).await,
            binding(&task_hash(task), &uni_hash(expected)),
            "step: {:?}",
            step
        );
    }
    for (task, uni) in (0_u8..).zip(tasks) {
        let task = task_hash(task);
        let expected = uni.map_or(Value::Null, |uni| binding(&task, &uni_hash(uni)));
        prop_assert_eq!(wire.call(hash_get(&task, false)).await, expected);
    }
    for (output, canonical) in (0_u8..).zip(outputs) {
        let output = output_hash(output);
        let reply = wire.call(output_get(&output)).await;
        if let Some((task, uni)) = canonical {
            prop_assert_eq!(&reply["taskhash"], &json!(task_hash(task)));
            prop_assert_eq!(&reply["outhash"], &json!(output));
            prop_assert_eq!(&reply["unihash"], &json!(uni_hash(uni)));
        } else {
            prop_assert_eq!(reply, Value::Null);
        }
    }
    Ok(())
}

async fn pr_workload(wire: &mut Wire, checksums: Vec<u8>) -> TestCaseResult {
    let mut assigned = BTreeMap::new();
    let mut previous = None;
    let mut revision = -1;
    for key in checksums {
        if previous != Some(key) {
            revision += 1;
            previous = Some(key);
            assigned.insert(key, revision);
        }
        let request = pr_request("get-pr", VERSION, ARCH, &key.to_string());
        prop_assert_eq!(wire.call(request).await, json!({"value": revision}));
    }
    for (key, value) in assigned {
        let request = pr_request("test-pr", VERSION, ARCH, &key.to_string());
        prop_assert_eq!(wire.call(request).await, json!({"value": value}));
    }
    Ok(())
}

#[test]
fn generated_workloads_match_hash_and_pr_models() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime");
    let fixture = rt.block_on(TestDb::start());
    let pool = fixture.db().pool();
    let server = server(pool);
    let cases = Cell::new(0_u64);
    let operations = prop_oneof![
        (0_u8..4, 0_u8..5).prop_map(|(task, proposed)| HashStep::Equiv { task, proposed }),
        (0_u8..4, 0_u8..3, 0_u8..5).prop_map(|(task, output, proposed)| HashStep::Output {
            task,
            output,
            proposed
        }),
    ];
    let mut runner = TestRunner::new(ProptestConfig {
        cases: 12,
        rng_seed: RngSeed::Fixed(0x4242_5345_5256),
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let workload = (
        proptest::collection::vec(operations, 12..32),
        proptest::collection::vec(0_u8..8, 12..24),
    );
    let result = runner.run(&workload, |(steps, checksums)| {
        rt.block_on(async {
            let case = cases.get();
            cases.set(case + 1);
            let id = domain(pool, &format!("model-{case}"), None).await;
            let mut wire = Wire::open(&server, id, Access::ReadWrite, HASH).await;
            let result = hash_workload(&mut wire, steps).await;
            wire.disconnect().await.expect("close workload session");
            result?;
            let mut wire = Wire::open(&server, id, Access::ReadWrite, PR).await;
            let result = pr_workload(&mut wire, checksums).await;
            wire.disconnect().await.expect("close PR workload session");
            result
        })
    });
    rt.block_on(fixture.close());
    result.expect("wire storage matches the generated hash and PR workloads");
}
