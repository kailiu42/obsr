use std::fs;

use obsr_config::components::AdminConfig;
use obsr_config::sections::LogFormat;
use obsr_config::{ConfigError, ConfigSource, EnvSource, FileSource, LoadOptions, load};
use tempfile::tempdir;

const ADMIN: &str = "\
database:
  url: postgres://obsr@localhost/obsr
  max_connections: 12
  min_connections: 2
  acquire_timeout: 5s
";
const DATABASE_ENV: &[(&str, &str)] = &[
    ("OBSR__DATABASE__URL", "postgres://obsr@localhost/obsr"),
    ("OBSR__DATABASE__MAX_CONNECTIONS", "12"),
    ("OBSR__DATABASE__MIN_CONNECTIONS", "2"),
    ("OBSR__DATABASE__ACQUIRE_TIMEOUT", "5s"),
];

fn load_admin(yaml: &str, vars: &[(&str, &str)]) -> Result<AdminConfig, ConfigError> {
    let dir = tempdir().expect("temporary config directory");
    let path = dir.path().join("admin.yaml");
    fs::write(&path, yaml).expect("write config");
    let env = if vars.is_empty() {
        EnvSource::None
    } else {
        EnvSource::Vars(
            vars.iter()
                .map(|&(key, value)| (key.into(), value.into()))
                .collect(),
        )
    };
    load(&LoadOptions {
        file: FileSource::Path(path),
        env,
        ..LoadOptions::default()
    })
}

fn assert_file_mapping_error(error: &ConfigError, field: &str) {
    let [issue] = error.issues() else {
        panic!("expected one mapping error at {field}: {error}");
    };
    assert_eq!(issue.path(), field, "{error}");
    assert!(
        matches!(issue.source(), ConfigSource::File { path, .. } if path.ends_with("admin.yaml")),
        "{error}"
    );
    assert_eq!(issue.reason(), "expected a mapping", "{error}");
}

#[test]
fn env_overrides_file_which_overrides_serde_defaults() {
    let default = load_admin(ADMIN, &[]).expect("load defaults");
    assert_eq!(default.log.format, LogFormat::Auto);

    let yaml = format!("{ADMIN}log:\n  format: pretty\n  filter: warn\n");
    let file = load_admin(&yaml, &[]).expect("load file overrides");
    assert_eq!(file.log.format, LogFormat::Pretty);

    let env = load_admin(
        &yaml,
        &[
            ("OBSR__LOG__FORMAT", "json"),
            ("OBSR__DATABASE", "{max_connections: 24}"),
        ],
    )
    .expect("load environment overrides");
    assert_eq!(env.log.format, LogFormat::Json);
    assert_eq!(env.log.filter.as_deref(), Some("warn"));
    assert_eq!(env.database.max_connections.get(), 24);
    assert_eq!(env.database.min_connections, 2);
}

#[test]
fn non_mapping_file_roots_are_rejected_even_with_complete_environment() {
    for yaml in ["hello\n", "[a]\n", "42\n"] {
        for vars in [&[][..], DATABASE_ENV] {
            let error = load_admin(yaml, vars).expect_err("reject non-mapping file root");
            assert_file_mapping_error(&error, ".");
        }
    }
}

#[test]
fn environment_cannot_repair_malformed_database_section() {
    let marker = "sensitive-database-section";
    let flow_map = [(
        "OBSR__DATABASE",
        "{url: 'postgres://obsr@localhost/obsr', max_connections: 12, min_connections: 2, acquire_timeout: 5s}",
    )];
    for yaml in [
        format!("database: {marker}\n"),
        format!("database: [{marker}]\n"),
    ] {
        for vars in [DATABASE_ENV, &flow_map] {
            let error = load_admin(&yaml, vars).expect_err("reject malformed database section");
            assert_file_mapping_error(&error, "database");
            assert!(!error.to_string().contains(marker));
            assert!(!format!("{error:?}").contains(marker));
        }
    }
}

#[test]
fn environment_cannot_repair_malformed_optional_log_section() {
    let yaml = format!("{ADMIN}log: malformed\n");
    let error = load_admin(&yaml, &[("OBSR__LOG__FORMAT", "json")])
        .expect_err("reject malformed log section");
    assert_file_mapping_error(&error, "log");
}

#[test]
fn environment_can_supply_a_null_database_section() {
    let config = load_admin("database: null\n", DATABASE_ENV).expect("load database from env");
    assert_eq!(config.database.max_connections.get(), 12);
}

#[test]
fn empty_and_null_file_roots_behave_like_an_empty_mapping() {
    let missing = load_admin("{}\n", &[]).expect_err("required settings are missing");
    for yaml in ["", "# comment only\n", "---\n", "~\n", "null\n"] {
        let error = load_admin(yaml, &[]).expect_err("required settings are missing");
        assert_eq!(error, missing, "input {yaml:?}");

        let config = load_admin(yaml, DATABASE_ENV).expect("load database from env");
        assert_eq!(config.database.max_connections.get(), 12, "input {yaml:?}");
    }
}

#[test]
fn errors_identify_full_unknown_and_missing_paths() {
    let unknown =
        load_admin(&format!("{ADMIN}  max_connectionz: 3\n"), &[]).expect_err("unknown YAML field");
    assert_eq!(unknown.issues()[0].path(), "database.max_connectionz");
    assert!(matches!(
        unknown.issues()[0].source(),
        ConfigSource::File { .. }
    ));
    assert!(unknown.issues()[0].reason().contains("unknown field"));

    let missing = load_admin(
        &ADMIN.replace("  url: postgres://obsr@localhost/obsr\n", ""),
        &[],
    )
    .expect_err("missing nested field");
    assert_eq!(missing.issues()[0].path(), "database.url");
    assert_eq!(missing.issues()[0].source(), &ConfigSource::Default);
}

#[test]
fn yaml_parse_errors_keep_location_but_do_not_render_input() {
    let marker = "yaml-sensitive-text";
    let broken = format!("database: [{marker}, }}\n");
    let duplicate = format!("database:\n  {marker}: one\n  {marker}: two\n");
    for (yaml, reason) in [
        (broken, "invalid YAML"),
        (duplicate, "duplicate YAML mapping key"),
    ] {
        let error = load_admin(&yaml, &[]).expect_err("invalid YAML");
        let issue = &error.issues()[0];
        assert_eq!(issue.reason(), reason);
        assert!(matches!(
            issue.source(),
            ConfigSource::File { path, line: Some(line), column: Some(column) }
                if path.ends_with("admin.yaml") && *line >= 1 && *column >= 1
        ));
        assert!(!error.to_string().contains(marker));
        assert!(!format!("{error:?}").contains(marker));
    }
}

#[test]
fn explicit_files_must_exist_and_be_utf8() {
    let dir = tempdir().expect("temporary config directory");
    let path = dir.path().join("admin.yaml");
    let options = LoadOptions {
        file: FileSource::Path(path.clone()),
        env: EnvSource::None,
        ..LoadOptions::default()
    };
    let missing = load::<AdminConfig>(&options).expect_err("explicit file required");
    assert!(missing.to_string().contains("configuration file not found"));

    fs::write(&path, [0xff]).expect("write non-UTF-8 config");
    let invalid = load::<AdminConfig>(&options).expect_err("non-UTF-8 YAML");
    assert!(invalid.to_string().contains("UTF-8"));
}

#[test]
fn yaml_does_not_resolve_include_directives() {
    let dir = tempdir().expect("temporary config directory");
    let target = dir.path().join("included.yaml");
    fs::write(&target, ADMIN).expect("write include target");
    let error = load_admin(&format!("!include {}\n", target.display()), &[])
        .expect_err("YAML includes are disabled");
    assert!(!error.to_string().contains("included.yaml"));
}

#[test]
fn semantic_errors_preserve_winning_sources_without_values() {
    let url_secret = "url-credential-marker";
    let yaml = ADMIN.replace("obsr@localhost", &format!("obsr:{url_secret}@localhost"));
    let error = load_admin(&yaml, &[("OBSR__DATABASE__MIN_CONNECTIONS", "15")])
        .expect_err("two semantic issues");
    let [url, pool] = error.issues() else {
        panic!("expected both errors: {error}")
    };
    assert_eq!(url.path(), "database.url");
    assert!(matches!(url.source(), ConfigSource::File { .. }));
    assert_eq!(pool.path(), "database.min_connections");
    assert_eq!(
        pool.source(),
        &ConfigSource::Env("OBSR__DATABASE__MIN_CONNECTIONS".into())
    );
    assert_eq!(error.to_string().lines().count(), 2);
    assert!(!error.to_string().contains(url_secret));
}
