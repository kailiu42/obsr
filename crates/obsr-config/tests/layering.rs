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

fn load_admin(yaml: &str, vars: &[(&str, &str)]) -> Result<AdminConfig, ConfigError> {
    let dir = tempdir().expect("temporary config directory");
    let path = dir.path().join("admin.yaml");
    fs::write(&path, yaml).expect("write config");
    load(&LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::Vars(
            vars.iter()
                .map(|&(key, value)| (key.into(), value.into()))
                .collect(),
        ),
        ..LoadOptions::default()
    })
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
    assert_eq!(env.database.max_connections, 24);
    assert_eq!(env.database.min_connections, 2);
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

    let missing = load_admin(&ADMIN.replace("  max_connections: 12\n", ""), &[])
        .expect_err("missing nested field");
    assert_eq!(missing.issues()[0].path(), "database.max_connections");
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
