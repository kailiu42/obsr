#[path = "support/source.rs"]
pub mod support;

use std::{
    io,
    sync::{Arc, Mutex},
};

use axum::http::{Method, StatusCode};
use obsr_api::Api;
use obsr_backend::{source::BackendSourceService, testing::TestSourceStore};
use obsr_db::{
    config::{ConfigurationRepository, PgConfiguration},
    redis::{DaemonHeartbeat, DaemonKind, DaemonState},
    testing::{TestDb, TestRedis},
};
use obsr_model::{
    types::Arch,
    xml::{
        self, About, Architecture, Configuration, Directory,
        configuration::{OnOff, Registration, Setting},
        directory::DirectoryItem,
    },
};
use serde_json::Value;
use tracing::instrument::WithSubscriber;

use support::{ADMIN, ALICE, BOB, SourceApi};

fn arch(name: &str) -> Arch {
    name.parse().expect("valid test architecture")
}

fn scheduler_names(config: &Configuration) -> Vec<&str> {
    config
        .settings
        .iter()
        .find_map(|setting| match setting {
            Setting::Schedulers(schedulers) => {
                Some(schedulers.arches.iter().map(Arch::as_str).collect())
            }
            _ => None,
        })
        .expect("configuration includes the schedulers element")
}

#[derive(Clone, Default)]
struct WarningLog(Arc<Mutex<Vec<u8>>>);

impl io::Write for WarningLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("warning log").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn instance_xml_and_authentication_contract() {
    let api = SourceApi::start().await;

    let response = api.call(Method::GET, "/about", None, "").await;
    response.assert_api_xml(StatusCode::OK, "about.xsd");
    let about: About = xml::from_str(response.text()).expect("decode /about");
    assert_eq!(about.title, "Open Build Service API");
    assert_eq!(about.description, "API to the Open Build Service");
    assert_eq!(about.revision, "2.10.50");
    assert_eq!(
        about.commit.as_deref(),
        Some(concat!("obsr-", env!("CARGO_PKG_VERSION"))),
    );
    let head = api.call(Method::HEAD, "/about", None, "").await;
    head.assert_status(StatusCode::OK);
    assert!(head.body.is_empty());

    for path in ["/architectures", "/architectures/local", "/configuration"] {
        api.call(Method::GET, path, None, "")
            .await
            .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    }
    api.call(Method::PUT, "/configuration", None, "")
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");

    let response = api
        .call(Method::GET, "/architectures", Some(ALICE), "")
        .await;
    response.assert_api_xml(StatusCode::OK, "directory.xsd");
    let directory: Directory = xml::from_str(response.text()).expect("decode architecture list");
    let names: Vec<_> = directory
        .items
        .iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.as_deref(),
            _ => None,
        })
        .collect();
    assert_eq!(
        directory.count,
        Some(u32::try_from(names.len()).expect("architecture count fits wire type")),
    );
    assert!(names.contains(&"local") && names.contains(&"x86_64"));

    let response = api
        .call(Method::GET, "/architectures/local", Some(BOB), "")
        .await;
    response.assert_api_xml(StatusCode::OK, "architecture.rng");
    let arch: Architecture = xml::from_str(response.text()).expect("decode architecture");
    assert_eq!(arch.name.as_str(), "local");
    api.call(Method::GET, "/architectures/LOCAL", Some(BOB), "")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unknown_architecture");

    let response = api
        .call(Method::GET, "/configuration", Some(ALICE), "")
        .await;
    response.assert_api_xml(StatusCode::OK, "configuration.rng");
    let config: Configuration = xml::from_str(response.text()).expect("decode configuration");
    assert!(scheduler_names(&config).is_empty());
    api.close().await;
}

#[tokio::test]
async fn configuration_ignores_scheduler_edits_and_immediately_changes_authorization() {
    let api = SourceApi::configured(None, |api, _| {
        api.with_scheduler_arches(vec![arch("x86_64")])
    })
    .await;
    let db_catalog = || async {
        let mut conn = api.db().pool().acquire().await.expect("acquire connection");
        PgConfiguration
            .list_architectures(&mut conn)
            .await
            .expect("read stored architecture catalog")
    };
    let catalog_before = db_catalog().await;

    // Prime the settings cache through a route that honors the anonymous switch.
    api.call(Method::GET, "/public", None, "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "not_found");

    let original = api
        .call(Method::GET, "/configuration", Some(ALICE), "")
        .await;
    original.assert_api_xml(StatusCode::OK, "configuration.rng");
    let original: Configuration =
        xml::from_str(original.text()).expect("decode seeded configuration");
    assert_eq!(scheduler_names(&original), ["x86_64"]);
    assert!(
        original
            .settings
            .contains(&Setting::EnforceProjectKeys(OnOff::Off)),
        "the seeded configuration must leave project key enforcement off",
    );
    let desired = "<configuration>\
        <title>API configuration &amp; schedulers</title>\
        <anonymous>off</anonymous>\
        <change_password>on</change_password>\
        <registration>allow</registration>\
        <cleanup_after_days>30</cleanup_after_days>\
        <schedulers><arch>riscv64</arch><arch>not_in_catalog</arch></schedulers>\
        </configuration>";

    api.call(Method::PUT, "/configuration", Some(BOB), desired)
        .await
        .assert_error(StatusCode::FORBIDDEN, "admin_required");
    let warnings = WarningLog::default();
    let output = warnings.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || output.clone())
        .finish();
    let response = api
        .call(Method::PUT, "/configuration", Some(ADMIN), desired)
        .with_subscriber(subscriber)
        .await;
    response.assert_status(StatusCode::OK);
    assert!(response.body.is_empty());
    assert!(
        serde_json::Deserializer::from_slice(&warnings.0.lock().expect("warning log"))
            .into_iter::<Value>()
            .map(|event| event.expect("structured warning event"))
            .any(|event| {
                event["level"] == "WARN"
                    && event["fields"]["setting"] == "schedulers"
                    && event["fields"]["message"] == "Ignoring read-only configuration setting"
            }),
        "legacy scheduler edits must emit a warning",
    );

    api.call(Method::GET, "/public", None, "")
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    let response = api.call(Method::GET, "/configuration", Some(BOB), "").await;
    response.assert_api_xml(StatusCode::OK, "configuration.rng");
    let current: Configuration =
        xml::from_str(response.text()).expect("decode updated configuration");
    assert!(
        current
            .settings
            .contains(&Setting::Title("API configuration & schedulers".into()))
    );
    assert!(
        current
            .settings
            .contains(&Setting::CleanupAfterDays("30".into()))
    );
    assert!(current.settings.contains(&Setting::Anonymous(OnOff::Off)));
    assert!(
        current
            .settings
            .contains(&Setting::ChangePassword(OnOff::Off))
    );
    assert!(
        current
            .settings
            .contains(&Setting::Registration(Registration::Deny))
    );
    assert_eq!(
        current
            .settings
            .iter()
            .find(|setting| matches!(setting, Setting::Description(_))),
        original
            .settings
            .iter()
            .find(|setting| matches!(setting, Setting::Description(_))),
        "unset fields must not be cleared by a partial update",
    );
    assert_eq!(scheduler_names(&current), ["x86_64"]);
    assert_eq!(db_catalog().await, catalog_before);

    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<configuration><title>Empty scheduler edit</title><schedulers/></configuration>",
    )
    .await
    .assert_status(StatusCode::OK);
    let response = api.call(Method::GET, "/configuration", Some(BOB), "").await;
    let current: Configuration = xml::from_str(response.text()).expect("decode empty-list edit");
    assert!(
        current
            .settings
            .contains(&Setting::Title("Empty scheduler edit".into()))
    );
    assert_eq!(scheduler_names(&current), ["x86_64"]);
    assert_eq!(db_catalog().await, catalog_before);

    api.call(
        Method::PUT,
        "/configuration",
        Some(ADMIN),
        "<not-configuration/>",
    )
    .await
    .assert_error(StatusCode::BAD_REQUEST, "validation_failed");
    let after_rejection = api
        .call(Method::GET, "/configuration", Some(ALICE), "")
        .await;
    after_rejection.assert_api_xml(StatusCode::OK, "configuration.rng");
    assert_eq!(
        xml::from_str::<Configuration>(after_rejection.text())
            .expect("decode unchanged configuration"),
        current,
        "malformed XML must not change the configuration",
    );
    api.close().await;
}

#[tokio::test]
async fn configuration_merges_static_and_heartbeat_architectures_in_name_order() {
    let (db, cache, (_idp, config)) =
        tokio::join!(TestDb::start(), TestRedis::start(), SourceApi::identity());
    let store = TestSourceStore::start(db.db()).await;
    let sources = Arc::new(
        BackendSourceService::connect(db.db().clone(), store.token_path())
            .expect("connect to the real source store"),
    );
    for (kind, name, instance, state) in [
        (
            DaemonKind::Scheduler,
            Some("i586"),
            "retained",
            DaemonState::Running,
        ),
        (
            DaemonKind::Scheduler,
            Some("aarch64"),
            "booting",
            DaemonState::Booting,
        ),
        (
            DaemonKind::Scheduler,
            Some("x86_64"),
            "overlap",
            DaemonState::Running,
        ),
        (
            DaemonKind::Dispatcher,
            None,
            "dispatcher",
            DaemonState::Running,
        ),
    ] {
        let heartbeat = DaemonHeartbeat {
            kind,
            arch: name.map(arch),
            instance: instance.into(),
            started_at: 1,
            state,
            scheduler: None,
        };
        cache
            .redis()
            .set_daemon_heartbeat(&heartbeat)
            .await
            .expect("register daemon heartbeat");
        if instance == "retained" {
            cache
                .redis()
                .remove_daemon_heartbeat(&heartbeat)
                .await
                .expect("gracefully remove live scheduler but retain the registration");
        }
    }

    let router = Api::new(
        &config,
        db.db().pool().clone(),
        Some(cache.redis().clone()),
        sources,
    )
    .expect("assemble source API with cache")
    .with_scheduler_arches(vec![arch("x86_64"), arch("riscv64"), arch("x86_64")])
    .router();
    let response =
        SourceApi::call_on(&router, Method::GET, "/configuration", Some(ALICE), "").await;
    response.assert_api_xml(StatusCode::OK, "configuration.rng");
    let derived: Configuration = xml::from_str(response.text()).expect("decode configuration");
    assert_eq!(
        scheduler_names(&derived),
        ["aarch64", "i586", "riscv64", "x86_64"]
    );

    drop((router, store));
    cache.close().await;
    db.close().await;
}
