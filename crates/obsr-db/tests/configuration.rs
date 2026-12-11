#![cfg(feature = "testing")]

use obsr_db::config::{
    Architecture, ArchitectureAvailability, ConfigError, ConfigurationRepository, PgConfiguration,
};
use obsr_db::testing::TestDb;
use obsr_model::types::Arch;
use time::OffsetDateTime;

#[tokio::test]
async fn seeds_match_upstream_and_architecture_availability_is_case_sensitive() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin architecture transaction");
    let seeded = PgConfiguration
        .list_architectures(&mut tx)
        .await
        .expect("load seeded architectures");
    assert_eq!(
        seeded
            .iter()
            .map(|arch| arch.name.as_str())
            .collect::<Vec<_>>(),
        [
            "aarch64",
            "aarch64_ilp32",
            "armv4l",
            "armv5el",
            "armv5l",
            "armv6el",
            "armv6l",
            "armv7el",
            "armv7hl",
            "armv7l",
            "armv8el",
            "hppa",
            "i586",
            "i686",
            "ia64",
            "k1om",
            "local",
            "loongarch64",
            "m68k",
            "mips",
            "mips32",
            "mips64",
            "ppc",
            "ppc64",
            "ppc64le",
            "ppc64p7",
            "riscv64",
            "s390",
            "s390x",
            "sparc",
            "sparc64",
            "sparc64v",
            "sparcv8",
            "sparcv9",
            "sparcv9v",
            "x86_64",
        ],
    );
    assert_eq!(available_names(&seeded), ["armv7l", "i586", "x86_64"]);
    assert!(matches!(
        PgConfiguration
            .set_available(
                &mut tx,
                &arch("X86_64"),
                ArchitectureAvailability::Unavailable,
            )
            .await,
        Err(ConfigError::UnknownArch),
    ));
    PgConfiguration
        .set_available(
            &mut tx,
            &arch("x86_64"),
            ArchitectureAvailability::Unavailable,
        )
        .await
        .expect("disable x86 scheduling");
    PgConfiguration
        .set_available(
            &mut tx,
            &arch("riscv64"),
            ArchitectureAvailability::Available,
        )
        .await
        .expect("enable riscv scheduling");
    tx.commit().await.expect("commit availability changes");

    let mut conn = pool.acquire().await.expect("read updated architectures");
    let catalog = PgConfiguration
        .list_architectures(&mut conn)
        .await
        .expect("list architectures");
    assert_eq!(available_names(&catalog), ["armv7l", "i586", "riscv64"]);
    assert!(catalog.iter().any(|entry| entry.name.as_str() == "x86_64"));
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn configuration_seeds_and_round_trips_the_typed_singleton() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let mut tx = pool.begin().await.expect("begin configuration transaction");
    let mut desired = PgConfiguration
        .get(&mut tx)
        .await
        .expect("read seeded settings");
    assert_eq!(desired.name, "private");
    assert_eq!(desired.title, "Open Build Service");
    assert!(
        desired
            .description
            .contains("Have fun and fast build times!")
    );
    assert_eq!(
        desired.admin_email.as_deref(),
        Some("unconfigured@openbuildservice.org")
    );
    assert_eq!(desired.default_tracker.as_deref(), Some("bnc"));
    assert_eq!(
        desired.obs_url.as_deref(),
        Some("https://unconfigured.openbuildservice.org")
    );
    assert_eq!(
        desired.unlisted_projects_filter.as_deref(),
        Some("^home:.+")
    );
    assert_eq!(
        desired.unlisted_projects_filter_description.as_deref(),
        Some("home projects")
    );
    assert!(desired.allow_user_to_create_home_project && desired.anonymous);
    assert!(desired.cleanup_empty_projects && desired.disable_publish_for_branches);
    assert!(desired.download_on_demand && desired.gravatar);
    assert!(!desired.default_access_disabled && !desired.disallow_group_creation);
    assert!(!desired.enforce_project_keys && !desired.hide_private_options);
    assert!(desired.cleanup_after_days.is_none());
    assert!(desired.api_url.is_none());
    let created_at = desired.created_at;
    let original_updated_at = desired.updated_at;

    desired.admin_email = Some("operator@example.test".into());
    desired.allow_user_to_create_home_project = false;
    desired.anonymous = false;
    desired.api_url = Some("https://api.example.test".into());
    desired.bugzilla_url = Some("https://bugs.example.test".into());
    desired.cleanup_after_days = Some(30);
    desired.cleanup_empty_projects = false;
    desired.code_of_conduct = Some("Treat others with respect.".into());
    desired.contact_name = Some("Operations Team".into());
    desired.contact_url = Some("https://contact.example.test".into());
    desired.created_at = OffsetDateTime::UNIX_EPOCH;
    desired.default_access_disabled = true;
    desired.default_tracker = None;
    desired.description = "Example builds".into();
    desired.disable_publish_for_branches = false;
    desired.disallow_group_creation = true;
    desired.download_on_demand = false;
    desired.download_url = Some("https://download.example.test".into());
    desired.enforce_project_keys = true;
    desired.gravatar = false;
    desired.hide_private_options = true;
    desired.http_proxy = Some("http://proxy.example.test:3128".into());
    desired.name = "example".into();
    desired.no_proxy = Some("api.example.test,internal.example.test".into());
    desired.obs_url = Some("https://obs.example.test".into());
    desired.theme = Some("example-theme".into());
    desired.title = "Example Build Service".into();
    desired.tos_url = Some("https://tos.example.test".into());
    desired.unlisted_projects_filter = Some("^test:".into());
    desired.unlisted_projects_filter_description = Some("test projects".into());
    desired.updated_at = OffsetDateTime::UNIX_EPOCH;
    desired.ymp_url = Some("https://install.example.test".into());
    PgConfiguration
        .update(&mut tx, &desired)
        .await
        .expect("replace all mutable settings");
    tx.commit().await.expect("commit configuration update");

    let mut conn = pool.acquire().await.expect("read committed settings");
    let actual = PgConfiguration
        .get(&mut conn)
        .await
        .expect("read updated settings");
    assert!(
        actual.updated_at >= original_updated_at,
        "update must use database timestamps"
    );
    desired.created_at = created_at;
    desired.updated_at = actual.updated_at;
    assert_eq!(actual, desired, "all mutable settings must round-trip");
    let rejected = sqlx::query(
        "INSERT INTO configuration (singleton, description) VALUES (false, 'second instance')",
    )
    .execute(&mut *conn)
    .await
    .expect_err("configuration cannot contain a second singleton key");
    assert_eq!(
        rejected.as_database_error().and_then(|db| db.constraint()),
        Some("configuration_singleton_check"),
    );
    drop(conn);
    fixture.close().await;
}

fn available_names(catalog: &[Architecture]) -> Vec<&str> {
    catalog
        .iter()
        .filter(|entry| entry.available)
        .map(|entry| entry.name.as_str())
        .collect()
}

fn arch(name: &str) -> Arch {
    Arch::try_from(name).expect("valid architecture name in test")
}
