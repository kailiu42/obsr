use std::{pin::pin, sync::Arc, time::Duration};

use obsr_backend::source::BackendSourceService;
use obsr_config::components::ApiConfig;
use obsr_db::testing::TestDb;
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use tokio::time::{sleep, timeout};

use super::*;
use crate::Api;

const MAIN_POOL_MAX: u32 = 10;
const TEST_TIMEOUT: Duration = Duration::from_secs(2);

async fn test_api(db: &TestDb) -> Api {
    let config: ApiConfig = serde_json::from_value(json!({
        "database": {"url": "postgres://unused@localhost/unused"},
        "redis": {"url": "redis://localhost:6379"},
        "public": {"domain_mode": "single", "api_url": "https://api.example.test"},
        "oidc": {
            "issuer": "https://idp.example.test",
            "audiences": ["obsr-api"],
            "clock_skew": "0s",
            "jwks_cache_ttl": "10m"
        }
    }))
    .expect("valid API test config");
    let pool = PgPoolOptions::new()
        .max_connections(MAIN_POOL_MAX)
        .acquire_timeout(Duration::from_millis(500))
        .connect_with((*db.db().pool().connect_options()).clone())
        .await
        .expect("connect API main pool");
    let sources = BackendSourceService::connect(db.db().clone(), "unused").expect("source client");
    Api::new(&config, pool, None, Arc::new(sources)).expect("configured API")
}

#[test]
fn project_canonical_xml() {
    let input = br#"<project kind="maintenance">
  <description>Packages &amp; fixes</description>
  <title>Release</title>
  <repository name="alpha"/>
  <repository name="zeta" rebuild="direct" block="local" linkedbuild="all">
    <hostsystem repository="standard" project="Host"/>
    <path project="Base" repository="second"/>
    <arch>x86_64</arch>
    <path project="Base" repository="first"/>
    <arch>aarch64</arch>
  </repository>
  <person role="maintainer" userid="alice"/>
  <person userid="bob" role="bugowner"/>
  <person userid="alice" role="bugowner"/>
  <group groupid="team" role="reviewer"/>
  <group groupid="zoe" role="reader"/>
  <group groupid="core" role="reader"/>
  <url>https://example.test/release</url>
  <devel project="Development"/>
  <link project="Parents" vrevmode="extend"/>
  <link project="Fallback"/>
  <access><disable/></access>
  <sourceaccess><disable/></sourceaccess>
  <useforbuild><enable/></useforbuild>
  <debuginfo><enable/></debuginfo>
  <publish><disable/></publish>
  <binarydownload><disable/></binarydownload>
  <build><enable arch="x86_64" repository="zeta"/><disable arch="aarch64"/></build>
  <lock><enable/></lock>
</project>"#;
    // Canonical element and attribute order follows upstream _project.xml.builder,
    // HasRelationships#render_relationships, FlagHelper.render, and Flag#to_xml.
    let expected = r#"<project name="home:alice:Release" kind="maintenance">
  <title>Release</title>
  <description>Packages &amp; fixes</description>
  <link project="Parents" vrevmode="extend"/>
  <link project="Fallback"/>
  <url>https://example.test/release</url>
  <devel project="Development"/>
  <person userid="alice" role="bugowner"/>
  <person userid="bob" role="bugowner"/>
  <person userid="alice" role="maintainer"/>
  <group groupid="core" role="reader"/>
  <group groupid="zoe" role="reader"/>
  <group groupid="team" role="reviewer"/>
  <lock>
    <enable/>
  </lock>
  <build>
    <enable arch="x86_64" repository="zeta"/>
    <disable arch="aarch64"/>
  </build>
  <publish>
    <disable/>
  </publish>
  <debuginfo>
    <enable/>
  </debuginfo>
  <useforbuild>
    <enable/>
  </useforbuild>
  <binarydownload>
    <disable/>
  </binarydownload>
  <sourceaccess>
    <disable/>
  </sourceaccess>
  <access>
    <disable/>
  </access>
  <repository name="zeta" rebuild="direct" block="local" linkedbuild="all">
    <path project="Base" repository="second"/>
    <path project="Base" repository="first"/>
    <hostsystem project="Host" repository="standard"/>
    <arch>x86_64</arch>
    <arch>aarch64</arch>
  </repository>
  <repository name="alpha"/>
</project>
"#;
    let project = "home:alice:Release".parse().unwrap();
    let (spec, _) = spec::project(parse_xml(input, Schema::Project).unwrap()).unwrap();
    assert_eq!(render::project(&project, &spec).unwrap(), expected);
}

#[test]
fn package_canonical_xml() {
    let input = br#"<package>
  <devel project="Devel"/>
  <url>https://example.test/widget</url>
  <bcntsynctag>widget-src</bcntsynctag>
  <description>Includes &lt;plugins&gt;</description>
  <person userid="alice" role="maintainer"/>
  <person userid="bob" role="bugowner"/>
  <group groupid="beta" role="maintainer"/>
  <group groupid="alpha" role="maintainer"/>
  <releasename>widget2</releasename>
  <sourceaccess><disable/></sourceaccess>
  <publish/>
  <build><enable/></build>
  <title>Widget</title>
</package>"#;
    let expected = r#"<package name="widget" project="home:alice">
  <title>Widget</title>
  <description>Includes &lt;plugins&gt;</description>
  <releasename>widget2</releasename>
  <devel project="Devel" package="widget"/>
  <person userid="bob" role="bugowner"/>
  <person userid="alice" role="maintainer"/>
  <group groupid="alpha" role="maintainer"/>
  <group groupid="beta" role="maintainer"/>
  <build>
    <enable/>
  </build>
  <sourceaccess>
    <disable/>
  </sourceaccess>
  <url>https://example.test/widget</url>
  <bcntsynctag>widget-src</bcntsynctag>
</package>
"#;
    let project = "home:alice".parse().unwrap();
    let package = "widget".parse().unwrap();
    let (spec, _) = spec::package(
        &project,
        &package,
        parse_xml(input, Schema::Package).unwrap(),
    )
    .unwrap();
    assert_eq!(
        render_package_meta(&project, &package, &spec).unwrap(),
        expected
    );
}

#[tokio::test]
async fn lock_pool_saturation_fails_fast_without_starving_main_pool() {
    let db = TestDb::start().await;
    let api = test_api(&db).await;
    let state = api.state();
    let projects = ["P1", "P2", "P3", "P4"];
    let mut held = Vec::with_capacity(projects.len());
    for name in projects {
        let project = name.parse().expect("valid project name");
        held.push(
            write_lock(state, &project)
                .await
                .unwrap_or_else(|error| panic!("acquire write lock for {name}: {error:?}")),
        );
    }

    let fifth = "P5".parse().expect("valid project name");
    let response = timeout(TEST_TIMEOUT, write_lock(state, &fifth))
        .await
        .expect("a saturated lock pool must fail within two seconds")
        .expect_err("four held locks must exhaust the lock pool")
        .into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers()["x-opensuse-errorcode"],
        "service_unavailable"
    );
    assert_eq!(response.headers()[header::RETRY_AFTER], "5");

    let mut main_connections = Vec::with_capacity(MAIN_POOL_MAX as usize);
    for _ in 0..MAIN_POOL_MAX {
        main_connections.push(
            state
                .pool
                .acquire()
                .await
                .expect("lock holders must not consume any main pool slots"),
        );
    }
    drop(main_connections);

    held.pop()
        .expect("one lock to release")
        .commit()
        .await
        .expect("release one held lock");
    write_lock(state, &fifth)
        .await
        .expect("acquire P5 after a lock pool slot is released")
        .commit()
        .await
        .expect("release P5");
    for transaction in held {
        transaction.commit().await.expect("release held lock");
    }
    drop(api);
    db.close().await;
}

#[tokio::test]
async fn same_project_writers_still_serialize() {
    let db = TestDb::start().await;
    let api = test_api(&db).await;
    let state = api.state();
    let project = "P1".parse().expect("valid project name");
    let mut first = write_lock(state, &project)
        .await
        .expect("first writer acquires project lock");
    let first_pid = sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
        .fetch_one(&mut *first)
        .await
        .expect("read first writer's backend PID");

    let second = {
        let mut second = pin!(write_lock(state, &project));
        tokio::select! {
            result = &mut second => {
                panic!("second writer returned before the first committed: {result:?}");
            }
            waited = timeout(TEST_TIMEOUT, async {
                // Observe a PostgreSQL lock wait, rather than assuming a delay means contention.
                loop {
                    let blocked = sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS (
                             SELECT FROM pg_locks
                             WHERE locktype = 'advisory' AND NOT granted
                               AND $1 = ANY(pg_blocking_pids(pid))
                         )",
                    )
                    .bind(first_pid)
                    .fetch_one(&state.pool)
                    .await
                    .expect("check if the first writer blocks another backend");
                    if blocked {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            }) => waited.expect("observe the second writer waiting for the first"),
        }

        first.commit().await.expect("commit first writer");
        timeout(TEST_TIMEOUT, second)
            .await
            .expect("second writer must finish after the first commits")
            .expect("second writer acquires project lock")
    };
    second.commit().await.expect("commit second writer");
    drop(api);
    db.close().await;
}

#[tokio::test]
async fn lock_error_maps_statement_timeout_to_unavailable() {
    let db = TestDb::start().await;
    let mut tx = db.db().pool().begin().await.expect("begin timeout test");
    sqlx::query("SET LOCAL statement_timeout = '50ms'")
        .execute(&mut *tx)
        .await
        .expect("set a transaction-local statement timeout");
    let error = sqlx::query("SELECT pg_sleep(1)")
        .execute(&mut *tx)
        .await
        .expect_err("PostgreSQL must cancel the slow statement");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("57014")
    );
    assert_eq!(
        lock_error(error).into_response().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    tx.rollback()
        .await
        .expect("roll back timed-out transaction");
    db.close().await;
}
