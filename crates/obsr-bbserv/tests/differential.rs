//! Run from the workspace with:
//! `BITBAKE_20=/checkout/2.0 BITBAKE_28=/checkout/2.8 cargo test -p obsr-bbserv --test differential -- --ignored --nocapture`.
//! Both checkouts must be runnable by the system Python. The oracle uses fresh
//! SQLite files; OBSR uses an isolated migrated PostgreSQL test database.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use obsr_bbserv::{Access, Limits, Server, SessionAccess};
use obsr_db::{testing::TestDb, yocto::domains::create_domain};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufStream};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const HASH: &[u8] = b"OEHASHEQUIV 1.1\n\n";
const PR: &[u8] = b"PRSERVICE 1.0\n\n";
const WAIT: Duration = Duration::from_secs(10);
const METHOD: &str = "oe.demo";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Release {
    V20,
    V28,
}

impl Release {
    fn checkout(self) -> PathBuf {
        let var = match self {
            Self::V20 => "BITBAKE_20",
            Self::V28 => "BITBAKE_28",
        };
        let path =
            std::env::var_os(var).unwrap_or_else(|| panic!("set {var} to a BitBake checkout"));
        Path::new(&path)
            .canonicalize()
            .unwrap_or_else(|error| panic!("cannot open {var} checkout {path:?}: {error}"))
    }
}

#[tokio::test]
#[ignore = "requires the BITBAKE_20 checkout and PostgreSQL"]
async fn bitbake_20_hash() {
    exercise(Release::V20, HASH).await;
}

#[tokio::test]
#[ignore = "requires the BITBAKE_28 checkout and PostgreSQL"]
async fn bitbake_28_hash() {
    exercise(Release::V28, HASH).await;
}

#[tokio::test]
#[ignore = "requires the BITBAKE_20 checkout and PostgreSQL"]
async fn bitbake_20_pr() {
    exercise(Release::V20, PR).await;
}

#[tokio::test]
#[ignore = "requires the BITBAKE_28 checkout and PostgreSQL"]
async fn bitbake_28_pr() {
    exercise(Release::V28, PR).await;
}

async fn exercise(release: Release, protocol: &[u8]) {
    let checkout = release.checkout();
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let domain = domain(pool, "differential").await;
    let rw = Listener::start(pool, domain, Access::ReadWrite, Limits::default()).await;
    let ro = Listener::start(pool, domain, Access::ReadOnly, Limits::default()).await;
    let dir = tempfile::tempdir().expect("create directory for oracle databases and sockets");
    if protocol == HASH {
        hash_workload(release, &checkout, dir.path(), rw.addr, ro.addr).await;
        native_tests(release, &checkout, pool).await;
    } else {
        pr_workload(release, &checkout, dir.path(), rw.addr, ro.addr).await;
    }
    db.close().await;
}

async fn domain(pool: &PgPool, name: &str) -> i64 {
    create_domain(
        &mut pool
            .acquire()
            .await
            .expect("acquire domain fixture connection"),
        name,
        None,
    )
    .await
    .expect("create test trust domain")
    .id
}

struct Listener {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Listener {
    async fn start(pool: &PgPool, domain: i64, access: Access, limits: Limits) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind Rust TCP listener");
        let addr = listener.local_addr().expect("obtain Rust listener address");
        let server = Arc::new(Server::new(pool.clone(), limits));
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener
                    .accept()
                    .await
                    .expect("accept Rust test connection");
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    // The wire assertions below are responsible for protocol errors.
                    let _ = server
                        .serve(stream, SessionAccess::new(domain, access))
                        .await;
                });
            }
        });
        Self { addr, task }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Oracle {
    path: PathBuf,
    child: Child,
}

impl Oracle {
    fn start(checkout: &Path, dir: &Path, protocol: &[u8], readonly: bool) -> Self {
        let service = if protocol == HASH { "hash" } else { "pr" };
        let database = dir.join(format!("{service}.db"));
        let mode = if readonly { "ro" } else { "rw" };
        let path = dir.join(format!("{service}-{mode}.sock"));
        let mut command = if protocol == HASH {
            let mut cmd = Command::new(checkout.join("bin/bitbake-hashserv"));
            cmd.arg("--bind")
                .arg(format!("unix://{}", path.display()))
                .arg("--database")
                .arg(&database);
            for (name, _) in std::env::vars_os() {
                if name.to_string_lossy().starts_with("HASHSERVER_") {
                    cmd.env_remove(name);
                }
            }
            if readonly {
                cmd.arg("--read-only");
            }
            cmd
        } else {
            let mut cmd = Command::new("python3");
            cmd.arg(fixture_dir().join("bitbake_fixture.py"))
                .arg("pr")
                .arg(database)
                .arg(&path)
                .arg(mode)
                .env("PYTHONPATH", checkout.join("lib"));
            cmd
        };
        let child = command
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|error| panic!("start upstream {service} {mode}: {error}"));
        Self { path, child }
    }

    async fn connect(&mut self) -> UnixStream {
        timeout(WAIT, async {
            loop {
                match UnixStream::connect(&self.path).await {
                    Ok(stream) => return stream,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        if let Some(status) = self.child.try_wait().expect("read oracle status") {
                            panic!("oracle at {} exited: {status}", self.path.display());
                        }
                        sleep(Duration::from_millis(10)).await;
                    }
                    Err(error) => panic!("connect to oracle at {}: {error}", self.path.display()),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("oracle did not bind {}", self.path.display()))
    }

    async fn stop(mut self) {
        self.child.kill().await.expect("stop upstream daemon");
    }
}

async fn send<W: AsyncWrite + Unpin>(wire: &mut W, frame: &[u8]) {
    timeout(WAIT, async {
        wire.write_all(frame).await?;
        wire.flush().await
    })
    .await
    .expect("send timeout")
    .expect("send request");
}

async fn line<R: AsyncBufRead + Unpin>(wire: &mut R) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    timeout(WAIT, wire.read_until(b'\n', &mut bytes))
        .await
        .expect("reply timeout")
        .expect("read reply");
    if bytes.is_empty() {
        return None;
    }
    assert_eq!(bytes.pop(), Some(b'\n'), "truncated line");
    Some(bytes)
}

async fn reply<R: AsyncBufRead + Unpin>(wire: &mut R) -> Option<Value> {
    let mut bytes = line(wire).await?;
    let value = serde_json::from_slice(&bytes).expect("valid JSON reply");
    if value != json!({"chunk-stream": null}) {
        return Some(value);
    }
    bytes.clear();
    loop {
        let chunk = line(wire).await.expect("unterminated chunk stream");
        if chunk.is_empty() {
            return Some(serde_json::from_slice(&bytes).expect("valid chunked JSON reply"));
        }
        bytes.extend_from_slice(&chunk);
    }
}

fn frame(request: &Value, chunked: bool) -> Vec<u8> {
    let body = serde_json::to_string(request).expect("serialize JSON request");
    if !chunked {
        let mut body = body.into_bytes();
        body.push(b'\n');
        return body;
    }
    let mut bytes = b"{\"chunk-stream\":null}\n".to_vec();
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(rest.floor_char_boundary(19));
        bytes.extend_from_slice(chunk.as_bytes());
        bytes.push(b'\n');
        rest = tail;
    }
    bytes.push(b'\n');
    bytes
}

#[derive(Default)]
struct Rows {
    // IDs and timestamps are server-local, but one ID must refer to exactly one
    // report and must survive subsequent reads, writes and reconnections.
    reports: BTreeMap<[String; 3], (u64, String)>,
}

impl Rows {
    fn normalize(&mut self, value: &mut Value) {
        if value.is_null() {
            return;
        }
        let row = value.as_object_mut().expect("output report object");
        let key = ["method", "taskhash", "outhash"].map(|field| {
            row[field]
                .as_str()
                .expect("report identity field")
                .to_owned()
        });
        let id = row
            .remove("id")
            .and_then(|id| id.as_u64())
            .expect("numeric report ID");
        assert_ne!(id, 0, "report ID must be positive");
        let time = row.remove("created").expect("report timestamp");
        let time = time
            .as_str()
            .filter(|s| !s.is_empty())
            .expect("nonempty report timestamp");
        if let Some((previous_id, previous_time)) = self.reports.get(&key) {
            assert_eq!((*previous_id, previous_time.as_str()), (id, time));
        } else {
            assert!(!self.reports.values().any(|(previous, _)| *previous == id));
            self.reports.insert(key, (id, time.into()));
        }
    }
}

struct Pair {
    upstream: BufStream<UnixStream>,
    rust: BufStream<TcpStream>,
    upstream_rows: Rows,
    rust_rows: Rows,
    release: Release,
}

impl Pair {
    async fn open(
        oracle: &mut Oracle,
        addr: SocketAddr,
        protocol: &[u8],
        release: Release,
    ) -> Self {
        let mut pair = Self {
            upstream: BufStream::new(oracle.connect().await),
            rust: BufStream::new(
                TcpStream::connect(addr)
                    .await
                    .expect("connect to Rust listener"),
            ),
            upstream_rows: Rows::default(),
            rust_rows: Rows::default(),
            release,
        };
        pair.send(protocol).await;
        pair
    }

    async fn reconnect(&mut self, oracle: &mut Oracle, addr: SocketAddr, protocol: &[u8]) {
        self.upstream = BufStream::new(oracle.connect().await);
        self.rust = BufStream::new(
            TcpStream::connect(addr)
                .await
                .expect("reconnect to Rust listener"),
        );
        self.send(protocol).await;
    }

    async fn send(&mut self, bytes: &[u8]) {
        send(&mut self.upstream, bytes).await;
        send(&mut self.rust, bytes).await;
    }

    async fn compare(&mut self, request: Value) -> Value {
        self.compare_frame(request, false).await
    }

    async fn compare_frame(&mut self, request: Value, chunked: bool) -> Value {
        self.send(&frame(&request, chunked)).await;
        let mut upstream = reply(&mut self.upstream)
            .await
            .unwrap_or_else(|| panic!("upstream closed on {request}"));
        let mut rust = reply(&mut self.rust)
            .await
            .unwrap_or_else(|| panic!("OBSR closed on {request}"));
        if request.get("get-outhash").is_some() || request["get"]["all"] == true {
            // gc_mark belongs to upstream's 2.8 GC protocol, not RFC 0005 §8.5.
            if self.release == Release::V28 && !upstream.is_null() {
                assert_eq!(
                    upstream
                        .as_object_mut()
                        .expect("upstream output report")
                        .remove("gc_mark"),
                    Some(json!("")),
                );
            }
            self.upstream_rows.normalize(&mut upstream);
            self.rust_rows.normalize(&mut rust);
        } else if request.get("get-stats").is_some() {
            normalize_stats(&mut upstream);
            normalize_stats(&mut rust);
        }
        assert_eq!(rust, upstream, "{request}");
        rust
    }

    async fn stream_line(&mut self, request: &str, expected: &[u8]) {
        self.send(format!("{request}\n").as_bytes()).await;
        assert_eq!(line(&mut self.upstream).await.as_deref(), Some(expected));
        assert_eq!(line(&mut self.rust).await.as_deref(), Some(expected));
    }
}

fn normalize_stats(reply: &mut Value) {
    let requests = reply["requests"]
        .as_object_mut()
        .expect("stats requests object");
    let num = requests["num"].as_u64().expect("stats request count");
    for key in ["total_time", "max_time", "average", "stdev"] {
        let seconds = requests
            .remove(key)
            .and_then(|value| value.as_f64())
            .expect("numeric request duration");
        assert!(seconds.is_finite() && seconds >= 0.0, "{key}: {seconds}");
        if num == 0 {
            assert_eq!(seconds, 0.0, "empty stats: {key}");
        }
    }
}

// Fixed seed; the addresses, Python process, DB identity sequences and wall
// clock do not influence which operations are sent to either server.
struct Workload(u64);

impl Workload {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn digest(&mut self) -> String {
        format!("{:064x}", self.next())
    }
}

fn report(task: &str, output: &str, unihash: &str) -> Value {
    json!({"report": {
        "method": METHOD, "taskhash": task, "outhash": output, "unihash": unihash,
    }})
}

fn get(task: &str, all: bool) -> Value {
    json!({"get": {"method": METHOD, "taskhash": task, "all": all}})
}

fn get_output(task: &str, output: &str) -> Value {
    // BitBake 2.0 requires taskhash even for a lookup by output hash.
    json!({"get-outhash": {"method": METHOD, "taskhash": task, "outhash": output}})
}

struct HashRecord {
    task: String,
    output: String,
    alternative: String,
    unihash: String,
}

async fn hash_workload(
    release: Release,
    checkout: &Path,
    dir: &Path,
    rw: SocketAddr,
    ro: SocketAddr,
) {
    let mut oracle = Oracle::start(checkout, dir, HASH, false);
    let mut pair = Pair::open(&mut oracle, rw, HASH, release).await;
    // OBSR stats are session-scoped, while the oracle's are process-wide.
    // This fresh process and connection see exactly the same requests.
    assert_eq!(
        pair.compare(json!({"get-stats": {}})).await,
        json!({"requests": {"num": 0}})
    );
    assert_eq!(
        pair.compare(json!({"ping": {}})).await,
        json!({"alive": true})
    );
    assert_eq!(
        pair.compare(json!({"get-stats": {}})).await,
        json!({"requests": {"num": 2}})
    );
    let mut rng = Workload(371);
    let mut reports: Vec<HashRecord> = Vec::new();
    let missing = rng.digest();
    let equiv = rng.digest();
    for index in 0..12 {
        let task = rng.digest();
        let candidate = rng.digest();
        let output = if index % 3 == 1 {
            // A fresh task with the same output must adopt the existing unihash.
            reports[index - 1].output.clone()
        } else {
            rng.digest()
        };
        let mut request = report(&task, &output, &candidate);
        if index == 0 {
            let row = request["report"]
                .as_object_mut()
                .expect("output report arguments");
            row.extend(
                [
                    ("owner", "builder"),
                    ("PN", "demo"),
                    ("PV", "1.2"),
                    ("PR", "r3"),
                    ("task", "do_compile"),
                    ("outhash_siginfo", "includes a newline\nand non-ASCII λ"),
                ]
                .map(|(field, value)| (field.into(), json!(value))),
            );
        }
        let answer = pair.compare_frame(request, index % 3 == 0).await;
        let unihash = if index % 3 == 1 {
            reports[index - 1].unihash.clone()
        } else {
            candidate.clone()
        };
        assert_eq!(answer["unihash"], unihash.as_str());
        let alternative = rng.digest();
        // Re-reporting a task may add a second output record, not rebind its unihash.
        assert_eq!(
            pair.compare(report(&task, &alternative, &candidate)).await["unihash"],
            unihash.as_str(),
        );
        pair.compare(get_output(&task, &alternative)).await;
        reports.push(HashRecord {
            task,
            output,
            alternative,
            unihash,
        });
        let previous = ((rng.next() >> 32) as usize) % reports.len();
        pair.compare(get(&reports[previous].task, true)).await;
    }
    let HashRecord {
        task,
        output,
        unihash,
        ..
    } = &reports[0];
    pair.compare(json!({"report-equiv": {
        "method": METHOD, "taskhash": equiv, "unihash": unihash,
    }}))
    .await;
    assert!(pair.compare(get(&equiv, true)).await.is_null());
    assert!(pair.compare(get(&missing, false)).await.is_null());

    pair.reconnect(&mut oracle, rw, HASH).await;
    assert_eq!(pair.compare(json!({"get-stream": null})).await, json!("ok"));
    for record in &reports {
        pair.stream_line(
            &format!("{METHOD} {}", record.task),
            record.unihash.as_bytes(),
        )
        .await;
    }
    pair.stream_line(&format!("{METHOD} {missing}"), b"").await;
    pair.stream_line("END", b"ok").await;
    if release == Release::V28 {
        assert_eq!(
            pair.compare(json!({"exists-stream": null})).await,
            json!("ok")
        );
        pair.stream_line(unihash, b"true").await;
        pair.stream_line(&missing, b"false").await;
        pair.stream_line("END", b"ok").await;
    } else {
        assert_eq!(
            pair.compare(json!({"backfill-wait": {}})).await,
            json!({"tasks": 0})
        );
    }
    for record in &reports {
        pair.compare(get(&record.task, true)).await;
        pair.compare(get_output(&record.task, &record.output)).await;
        pair.compare(get_output(&record.task, &record.alternative))
            .await;
    }
    assert_eq!(
        pair.compare(get(&equiv, false)).await["unihash"],
        unihash.as_str()
    );

    oracle.stop().await;
    let mut oracle = Oracle::start(checkout, dir, HASH, true);
    pair.reconnect(&mut oracle, ro, HASH).await;
    pair.compare(get(task, true)).await;
    let proposal = report(&missing, output, &missing);
    if release == Release::V28 {
        assert_eq!(pair.compare(proposal).await["unihash"], unihash.as_str());
        assert_eq!(
            pair.compare(report(&missing, &missing, &missing)).await["unihash"],
            missing.as_str(),
        );
    } else {
        // 2.0 closes on read-only report; OBSR implements 2.8's non-writing prediction.
        pair.send(&frame(&proposal, false)).await;
        assert!(reply(&mut pair.upstream).await.is_none());
        assert_eq!(
            reply(&mut pair.rust).await.expect("OBSR output prediction")["unihash"],
            unihash.as_str(),
        );
        pair.reconnect(&mut oracle, ro, HASH).await;
    }
    pair.send(&frame(
        &json!({"report-equiv": {"method": METHOD, "taskhash": missing, "unihash": unihash}}),
        false,
    ))
    .await;
    // Upstream does not send a fault frame for this disabled command. RFC 0005
    // requires OBSR to signal a protocol error before ending the session.
    assert!(reply(&mut pair.upstream).await.is_none());
    assert_eq!(
        reply(&mut pair.rust)
            .await
            .expect("read-only command denial"),
        json!({"invoke-error": {"message": "read-only session"}}),
    );
    assert!(reply(&mut pair.rust).await.is_none());
    pair.reconnect(&mut oracle, ro, HASH).await;
    assert!(pair.compare(get(&missing, false)).await.is_null());
    assert!(pair.compare(get_output(&missing, &missing)).await.is_null());
    pair.compare(get_output(task, output)).await;
    oracle.stop().await;
}

fn pr_request(command: &str, version: &str, arch: &str, checksum: &str) -> Value {
    json!({(command): {"version": version, "pkgarch": arch, "checksum": checksum}})
}

async fn pr_workload(
    release: Release,
    checkout: &Path,
    dir: &Path,
    rw: SocketAddr,
    ro: SocketAddr,
) {
    let mut oracle = Oracle::start(checkout, dir, PR, false);
    let mut pair = Pair::open(&mut oracle, rw, PR, release).await;
    let mut rng = Workload(8_005);
    let mut requests = Vec::new();
    for index in 0..16 {
        let version = format!("4.{}", (rng.next() >> 32) % 3);
        let arch = if (rng.next() >> 32).is_multiple_of(2) {
            "test-linux"
        } else {
            "test-cross"
        };
        let checksum = rng.digest();
        let request = pr_request("get-pr", &version, arch, &checksum);
        pair.compare_frame(request.clone(), index % 4 == 0).await;
        requests.push(request);
        let previous = ((rng.next() >> 32) as usize) % requests.len();
        pair.compare(requests[previous].clone()).await;
    }
    pair.reconnect(&mut oracle, rw, PR).await;
    for request in &requests {
        pair.compare(request.clone()).await;
    }
    let hit = pr_request("get-pr", "v-ro", "test-linux", "A");
    let miss = pr_request("get-pr", "v-ro", "test-linux", "B");
    for (request, value) in [(&hit, 0), (&miss, 1), (&hit, 2), (&hit, 2)] {
        assert_eq!(pair.compare(request.clone()).await, json!({"value": value}));
    }
    if release == Release::V28 {
        assert_eq!(
            pair.compare(json!({"is-readonly": {}})).await,
            json!({"readonly": false})
        );
        assert_eq!(
            pair.compare(pr_request("test-pr", "v-ro", "test-linux", "B"))
                .await,
            json!({"value": 1}),
        );
        assert_eq!(
            pair.compare(json!({"test-package": {"version": "v-ro", "pkgarch": "test-linux"}}))
                .await,
            json!({"value": true}),
        );
        assert_eq!(
            pair.compare(json!({"max-package-pr": {"version": "v-ro", "pkgarch": "test-linux"}}))
                .await,
            json!({"value": 2}),
        );
    }
    oracle.stop().await;

    let mut oracle = Oracle::start(checkout, dir, PR, true);
    pair.reconnect(&mut oracle, ro, PR).await;
    assert_eq!(
        pair.compare(json!({"is-readonly": {}})).await,
        json!({"readonly": true})
    );
    for request in requests {
        if release == Release::V28 {
            pair.compare(json!({"test-pr": request["get-pr"]})).await;
        }
        pair.compare(request).await;
    }
    for (request, value) in [(&miss, 3), (&hit, 2), (&miss, 3)] {
        assert_eq!(pair.compare(request.clone()).await, json!({"value": value}));
    }
    oracle.stop().await;

    // A different checksum must take the predicted number. The original miss
    // must then allocate a new number, not read a binding written in RO mode.
    let mut oracle = Oracle::start(checkout, dir, PR, false);
    pair.reconnect(&mut oracle, rw, PR).await;
    assert_eq!(
        pair.compare(pr_request("get-pr", "v-ro", "test-linux", "actual"))
            .await,
        json!({"value": 3}),
    );
    assert_eq!(pair.compare(miss).await, json!({"value": 4}));
    oracle.stop().await;
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")
}

async fn native_tests(release: Release, checkout: &Path, pool: &PgPool) {
    // Run upstream's own test methods and runner, substituting only the server
    // fixture. Excluded: daemon/upstream/read-only fixture management (RO
    // wire behavior is compared above), alternate transports, auth, DB/GC
    // administration, and the unbounded upstream stress cases.
    let common = [
        "test_create_hash",
        "test_create_equivalent",
        "test_duplicate_taskhash",
        "test_diverging_report_race",
        "test_diverging_report_reverse_race",
        "test_huge_message",
    ];
    let newer: &[_] = if release == Release::V28 {
        &[
            "test_unihash_exsits",
            "test_get_unihash_batch",
            "test_unihash_exists_batch",
            "test_client_pool_get_unihashes",
            "test_client_pool_unihash_exists",
            "test_report_rejects_invalid_unihash",
            "test_equivreport_rejects_invalid_unihash",
        ]
    } else {
        &[]
    };
    let cli: &[_] = if release == Release::V28 {
        &[
            "test_get",
            "test_get_outhash",
            "test_stats",
            "test_unihash_exsits",
            "test_unihash_exsits_quiet",
        ]
    } else {
        &[]
    };
    let tests = common
        .iter()
        .chain(newer)
        .map(|&test| ("tcp", test))
        .chain(cli.iter().map(|&test| ("cli", test)));
    for (suite, test) in tests {
        let domain = domain(pool, &format!("{suite}-{test}")).await;
        // The upstream huge-message case tests transport chunking, not the
        // production message ceiling. Keep the default physical line limit.
        let limits = if test == "test_huge_message" {
            Limits {
                max_message_bytes: NonZeroUsize::new(16 * 1024 * 1024).expect("positive limit"),
                max_chunks: NonZeroUsize::new(1024).expect("positive limit"),
                ..Limits::default()
            }
        } else {
            Limits::default()
        };
        let listener = Listener::start(pool, domain, Access::ReadWrite, limits).await;
        let output = timeout(
            WAIT,
            Command::new("python3")
                .arg(fixture_dir().join("bitbake_fixture.py"))
                .arg("native")
                .arg(checkout.join("bin/bitbake-selftest"))
                .arg(suite)
                .arg(test)
                .env("PYTHONPATH", checkout.join("lib"))
                .env("PYTHONDONTWRITEBYTECODE", "1")
                .env("OBSR_BBSERV_NATIVE_ADDR", listener.addr.to_string())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap_or_else(|_| panic!("upstream {test} timed out"))
        .unwrap_or_else(|error| panic!("run upstream {test}: {error}"));
        assert!(
            output.status.success(),
            "upstream {test} failed ({}):\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
    }
}
