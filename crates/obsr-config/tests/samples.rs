use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use obsr_config::{Component, EnvSource, FileSource, LoadOptions, SecretFiles, check, schema};
use serde_json::{Value, json};

fn sample_path(component: Component) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("samples")
        .join(format!("{component}.yaml"))
}

fn parse_sample(path: &Path) -> Value {
    let yaml =
        fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let options = serde_saphyr::options! { strict_booleans: true };
    serde_saphyr::from_str_with_options(&yaml, options)
        .unwrap_or_else(|err| panic!("parse {}: {err}", path.display()))
}

fn mount_secrets(document: &mut Value, mount: &Path) {
    match document {
        Value::Object(fields) => {
            for (key, value) in fields {
                let contents: &[u8] = match key.as_str() {
                    "password_file" | "client_secret_file" | "kek_file" | "signing_key_file" => {
                        b"sample-test-only\n"
                    }
                    "session_keys_file" => b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
                    "key_file" => b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n",
                    _ => {
                        mount_secrets(value, mount);
                        continue;
                    }
                };
                let placeholder = value.as_str().expect("sample secret path must be a string");
                let name = Path::new(placeholder)
                    .file_name()
                    .expect("sample secret path must name a file");
                let path = mount.join(name);
                fs::write(&path, contents)
                    .unwrap_or_else(|err| panic!("write mounted secret {}: {err}", path.display()));
                if matches!(key.as_str(), "kek_file" | "key_file") {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                        .expect("set mounted key permissions");
                }
                *value = Value::String(
                    path.into_os_string()
                        .into_string()
                        .expect("test mount path must be UTF-8"),
                );
            }
        }
        Value::Array(items) => {
            for item in items {
                mount_secrets(item, mount);
            }
        }
        _ => {}
    }
}

#[test]
fn pre_obsr_47_api_sample_still_validates() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pre-obsr-47");
    check(
        Component::Api,
        &LoadOptions {
            file: FileSource::Path(fixtures.join("api.yaml")),
            env: EnvSource::None,
            secret_files: SecretFiles::PathOnly,
        },
    )
    .expect("pre-OBSR-47 API sample");
}

#[test]
fn pre_obsr_47_dispatcher_sample_requires_capability_configuration() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pre-obsr-47");
    let error = check(
        Component::Dispatcher,
        &LoadOptions {
            file: FileSource::Path(fixtures.join("dispatcher.yaml")),
            env: EnvSource::None,
            secret_files: SecretFiles::PathOnly,
        },
    )
    .expect_err("dispatcher must have capability configuration");
    assert_eq!(error.issues()[0].path(), "dispatcher.capability");
    assert_eq!(error.issues()[0].reason(), "missing required field");
}

#[test]
fn samples_load_with_mounted_secret_files() {
    let dir = tempfile::tempdir().expect("create a temporary directory for the samples");
    let root = dir
        .path()
        .canonicalize()
        .expect("resolve the temporary directory");
    let mount = root.join("secrets");
    fs::create_dir(&mount).expect("create a temporary secret mount");

    for component in Component::ALL {
        let original = sample_path(component);
        let mut document = parse_sample(&original);
        check(
            component,
            &LoadOptions {
                file: FileSource::Path(original),
                env: EnvSource::None,
                secret_files: SecretFiles::PathOnly,
            },
        )
        .unwrap_or_else(|err| panic!("{component} unmodified sample: {err}"));

        mount_secrets(&mut document, &mount);
        // Write the copy as JSON (also valid YAML) to preserve scalar types and
        // escape the temporary paths safely.
        let staged = root.join(format!("{component}.yaml"));
        {
            let file = File::create(&staged)
                .unwrap_or_else(|err| panic!("create {component} mounted sample: {err}"));
            serde_json::to_writer(file, &document)
                .unwrap_or_else(|err| panic!("write {component} mounted sample: {err}"));
        }

        let options = LoadOptions {
            file: FileSource::Path(staged),
            env: EnvSource::None,
            secret_files: SecretFiles::Read,
        };
        check(component, &options)
            .unwrap_or_else(|err| panic!("{component} sample with mounted secrets: {err}"));

        let mounted_files = [
            Some((
                "database.password_file",
                &document["database"]["password_file"],
            )),
            (!matches!(component, Component::Admin | Component::Cachestore))
                .then(|| ("redis.password_file", &document["redis"]["password_file"])),
            (component == Component::Dispatcher).then(|| {
                (
                    "dispatcher.capability.signing_key_file",
                    &document["dispatcher"]["capability"]["signing_key_file"],
                )
            }),
            (component == Component::Api).then(|| {
                (
                    "trigger_tokens.keys[0].key_file",
                    &document["trigger_tokens"]["keys"][0]["key_file"],
                )
            }),
        ];
        for (field, value) in mounted_files.into_iter().flatten() {
            let secret_file = value
                .as_str()
                .unwrap_or_else(|| panic!("{component} sample must mount {field}"));
            let unmounted = mount.join("unmounted-secret");
            fs::rename(secret_file, &unmounted).expect("unmount the sample secret");
            let error = check(component, &options)
                .expect_err("sample must fail when its mounted secret is absent");
            assert_eq!(error.issues()[0].path(), field);
            assert_eq!(error.issues()[0].reason(), "secret file not found");
            fs::rename(unmounted, secret_file).expect("restore the sample secret");
        }
    }
}

#[test]
fn samples_conform_to_exported_schemas() {
    for component in Component::ALL {
        let mut document = parse_sample(&sample_path(component));
        let validator = jsonschema::validator_for(&schema(component))
            .unwrap_or_else(|err| panic!("compile {component} schema: {err}"));
        validator
            .validate(&document)
            .unwrap_or_else(|err| panic!("{component} sample: {err}"));

        let url = document["database"]
            .as_object_mut()
            .expect("sample must contain a database section")
            .remove("url")
            .expect("sample must contain database.url");
        assert!(
            !validator.is_valid(&document),
            "{component} schema must require database.url"
        );

        document["database"]["url"] = json!(42);
        assert!(
            !validator.is_valid(&document),
            "{component} schema must reject a numeric database.url"
        );

        document["database"]["url"] = url;
        document["database"]
            .as_object_mut()
            .expect("sample must contain a database section")
            .remove("password_file");
        document["database"]["password"] = json!("inline-secret-test-only");
        assert!(
            !validator.is_valid(&document),
            "{component} schema must reject an inline database password"
        );
    }
}
