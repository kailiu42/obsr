use std::{fs, time::Duration};

use obsr_config::{
    ConfigError, EnvSource, FileSource, LoadOptions,
    components::SrcstoreConfig,
    load,
    sections::{SourceServicePolicy, SourceServicePolicyError},
};
use obsr_model::service::{ServiceMode, ServiceParam, ServicePlan, ServiceProgram, ServiceStep};
use tempfile::tempdir;

const CONFIG: &str = "\
database: {url: 'postgres://obsr@localhost/obsr', max_connections: 8, min_connections: 1, acquire_timeout: 5s}
storage:
  listen: '[::]:9100'
  shard: primary-1
  data_dir: /var/lib/obsr/storage
  internal_url: http://storage.obsr.svc:9100
  external_url: https://storage.example.test/shards/primary-1/
  service_auth:
    allowed_service_accounts: [system:serviceaccount:obsr:api]
";

fn load_policy(source_service_yaml: &str) -> Result<SourceServicePolicy, ConfigError> {
    let dir = tempdir().expect("temporary config directory");
    let path = dir.path().join("srcstore.yaml");
    fs::write(&path, format!("{CONFIG}{source_service_yaml}")).expect("write srcstore config");
    load::<SrcstoreConfig>(&LoadOptions {
        file: FileSource::Path(path),
        env: EnvSource::None,
        ..LoadOptions::default()
    })
    .map(|config| config.source_service)
}

fn invalid_config(yaml: &str, path: &str) -> ConfigError {
    let error = load_policy(yaml).expect_err("invalid policy should not load");
    assert_eq!(error.issues()[0].path(), path, "{yaml}: {error}");
    error
}

fn step(program: ServiceProgram, mode: ServiceMode, args: &[(&str, &str)]) -> ServiceStep {
    named_step(program.name(), mode, args)
}

fn named_step(name: &str, mode: ServiceMode, args: &[(&str, &str)]) -> ServiceStep {
    ServiceStep {
        name: name.parse().expect("valid service name"),
        mode,
        params: args
            .iter()
            .map(|&(name, value)| ServiceParam {
                name: name.into(),
                value: value.into(),
            })
            .collect(),
    }
}

#[test]
fn existing_srcstore_configuration_grants_no_download_egress() {
    let policy = load_policy("").expect("existing configuration remains valid");
    let limits = policy.limits();
    assert_eq!(limits.step_cpu_millis, 1000);
    assert_eq!(limits.step_memory_bytes, 1 << 30);
    assert_eq!(limits.step_pids, 128);
    assert_eq!(limits.step_timeout.as_std(), Duration::from_secs(300));
    assert_eq!(limits.run_timeout.as_std(), Duration::from_secs(900));
    assert_eq!(limits.scratch_bytes, 2 << 30);
    assert_eq!(limits.output_bytes, 1 << 30);
    assert_eq!(limits.output_files, 4096);

    let local_only = step(ServiceProgram::DownloadFiles, ServiceMode::LocalOnly, &[]);
    let plan = ServicePlan::new(vec![local_only.clone()]).expect("valid local-only plan");
    assert_eq!(
        policy
            .select_server_steps(&plan)
            .expect("local-only download does not require server network approval")
            .count(),
        0,
    );

    let plan = ServicePlan::new(vec![
        named_step("vendor_fetch", ServiceMode::Manual, &[]),
        local_only,
        step(ServiceProgram::DownloadFiles, ServiceMode::ServerOnly, &[]),
        step(ServiceProgram::DownloadFiles, ServiceMode::TryLocal, &[]),
    ])
    .expect("valid download arguments");
    assert_eq!(
        policy.select_server_steps(&plan).err(),
        Some(SourceServicePolicyError::DownloadEgressRequired { position: 3 }),
    );
}

#[test]
fn inactive_unknown_services_need_no_server_approval() {
    let plan = ServicePlan::new(vec![
        named_step(
            "vendor_fetch",
            ServiceMode::Manual,
            &[("profile", "release")],
        ),
        named_step("vendor_prepare", ServiceMode::LocalOnly, &[]),
        named_step("vendor_cleanup", ServiceMode::Disabled, &[]),
        named_step("tar", ServiceMode::BuildTime, &[]),
    ])
    .expect("valid inactive definitions");

    assert_eq!(
        SourceServicePolicy::default()
            .select_server_steps(&plan)
            .expect("inactive definitions do not require server approval")
            .count(),
        0,
    );
}

#[test]
fn policy_disables_even_an_unselected_step_before_exposing_any_step() {
    let policy =
        load_policy("source_service: {disabled_programs: [set_version], limits: {max_steps: 1}}\n")
            .expect("valid restrictive policy");
    let plan = ServicePlan::new(vec![
        named_step("vendor_fetch", ServiceMode::LocalOnly, &[]),
        step(ServiceProgram::DownloadFiles, ServiceMode::Default, &[]),
        step(ServiceProgram::DownloadFiles, ServiceMode::ServerOnly, &[]),
        step(
            ServiceProgram::SetVersion,
            ServiceMode::Disabled,
            &[("version", "private-version")],
        ),
    ])
    .expect("valid plan");
    let error = policy
        .select_server_steps(&plan)
        .err()
        .expect("policy disable applies to the entire plan");
    assert_eq!(
        error,
        SourceServicePolicyError::DisabledProgram {
            position: 4,
            program: ServiceProgram::SetVersion,
        },
    );
    assert!(!error.to_string().contains("private-version"));
    assert!(!format!("{error:?}").contains("private-version"));
}

#[test]
fn selected_steps_keep_order_and_only_download_has_proxy_access() {
    let policy = load_policy(
        "\
source_service:
  download_egress:
    proxy_url: https://egress.obsr.svc:8443
    allowed_origins: ['https://SOURCES.example.test:443', 'https://archive.example.test:444/']
",
    )
    .expect("explicit proxy and exact HTTPS origins");
    let plan = ServicePlan::new(vec![
        named_step("vendor_fetch", ServiceMode::Manual, &[]),
        step(ServiceProgram::DownloadFiles, ServiceMode::Default, &[]),
        named_step("tar", ServiceMode::BuildTime, &[]),
        step(
            ServiceProgram::VerifyFile,
            ServiceMode::TryLocal,
            &[
                ("file", "source.tar.gz"),
                (
                    "checksum",
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
            ],
        ),
        step(
            ServiceProgram::Recompress,
            ServiceMode::ServerOnly,
            &[("file", "*.tar.gz"), ("compression", "xz")],
        ),
        named_step("vendor_cleanup", ServiceMode::Disabled, &[]),
        step(
            ServiceProgram::ExtractFile,
            ServiceMode::Default,
            &[("archive", "source.tar.xz"), ("files", "pkg.spec")],
        ),
        step(ServiceProgram::SetVersion, ServiceMode::Default, &[]),
    ])
    .expect("valid ordered plan");

    let mut selected = policy.select_server_steps(&plan).expect("approved run");
    let download = selected.next().expect("first step downloads");
    assert!(std::ptr::eq(download.step(), &plan.steps()[1]));
    assert_eq!(download.executable(), "/usr/lib/obs/service/download_files");
    let proxy = download
        .download_egress()
        .expect("explicitly granted proxy");
    assert_eq!(proxy.proxy_url().as_str(), "https://egress.obsr.svc:8443/");
    assert_eq!(
        proxy
            .allowed_origins()
            .map(|url| url.as_str())
            .collect::<Vec<_>>(),
        [
            "https://sources.example.test/",
            "https://archive.example.test:444/",
        ],
    );
    for (index, executable) in [
        (3, "/usr/lib/obs/service/verify_file"),
        (4, "/usr/lib/obs/service/recompress"),
        (6, "/usr/lib/obs/service/extract_file"),
        (7, "/usr/lib/obs/service/set_version"),
    ] {
        let approved = selected.next().expect("selected step");
        assert!(std::ptr::eq(approved.step(), &plan.steps()[index]));
        assert_eq!(approved.executable(), executable);
        assert!(
            approved.download_egress().is_none(),
            "{} must not inherit download egress",
            approved.step().name,
        );
    }
    assert!(selected.next().is_none());
}

#[test]
fn step_limit_counts_only_selected_steps_at_default_and_reduced_caps() {
    let default = load_policy("").expect("valid default policy");
    let tighter =
        load_policy("source_service: {limits: {max_steps: 1}}\n").expect("can reduce step limit");

    for (policy, limit) in [(&default, 16_u8), (&tighter, 1)] {
        let mut steps =
            vec![step(ServiceProgram::SetVersion, ServiceMode::Default, &[]); usize::from(limit)];
        steps.insert(0, named_step("vendor_fetch", ServiceMode::Manual, &[]));
        steps.push(step(
            ServiceProgram::SetVersion,
            ServiceMode::BuildTime,
            &[],
        ));
        let at_limit = ServicePlan::new(steps.clone()).expect("valid plan at execution limit");
        assert_eq!(
            policy
                .select_server_steps(&at_limit)
                .expect("unselected steps do not consume capacity")
                .count(),
            usize::from(limit),
        );
        steps.push(step(
            ServiceProgram::DownloadFiles,
            ServiceMode::Default,
            &[],
        ));
        let over_limit = ServicePlan::new(steps).expect("execution limit is separate from parsing");
        assert_eq!(
            policy.select_server_steps(&over_limit).err(),
            Some(SourceServicePolicyError::StepLimit { limit }),
        );
    }
}

#[test]
fn resource_limits_can_only_be_lowered_to_positive_values() {
    for (field, valid, zero, too_high) in [
        ("step_cpu_millis", "750", "0", "1001"),
        ("step_memory_bytes", "1048576", "0", "1073741825"),
        ("step_pids", "64", "0", "129"),
        ("step_timeout", "1ms", "0s", "300.001s"),
        ("max_steps", "1", "0", "17"),
        ("run_timeout", "200s", "0s", "900.001s"),
        ("scratch_bytes", "1073741824", "0", "2147483649"),
        ("output_bytes", "524288", "0", "1073741825"),
        ("output_files", "32", "0", "4097"),
    ] {
        let yaml = |value| format!("source_service:\n  limits:\n    {field}: {value}\n");
        load_policy(&yaml(valid)).unwrap_or_else(|err| panic!("{field}: {err}"));
        for invalid in [zero, too_high] {
            invalid_config(&yaml(invalid), &format!("source_service.limits.{field}"));
        }
    }
}

#[test]
fn proxy_and_origins_cannot_be_ambiguous_or_supply_credentials() {
    fn yaml(proxy: &str, origin: &str) -> String {
        format!(
            "source_service:\n  download_egress:\n    proxy_url: '{proxy}'\n    allowed_origins: {origin}\n"
        )
    }

    const PROXY: &str = "https://egress.obsr.svc";
    const ORIGIN: &str = "['https://sources.example.test']";
    const PROXY_FIELD: &str = "source_service.download_egress.proxy_url";
    const ORIGINS_FIELD: &str = "source_service.download_egress.allowed_origins";

    invalid_config(&yaml(PROXY, "[]"), ORIGINS_FIELD);
    for bad in [
        "http://sources.example.test",
        "https://sources.example.test/a/..",
        "https://sources.example.test:0",
        "https://sources.example.test?",
        "https://sources.example.test#",
        "https://@sources.example.test",
        "https://private-user:private-pass@sources.example.test",
    ] {
        for error in [
            invalid_config(&yaml(bad, ORIGIN), PROXY_FIELD),
            invalid_config(
                &yaml(PROXY, &format!("['{bad}']")),
                &format!("{ORIGINS_FIELD}[0]"),
            ),
        ] {
            for marker in ["private-user", "private-pass"] {
                assert!(!error.to_string().contains(marker));
                assert!(!format!("{error:?}").contains(marker));
            }
        }
    }
    for bad in [
        "https://*.example.test",
        "https://127.0.0.1",
        "https://[::1]",
    ] {
        invalid_config(
            &yaml(PROXY, &format!("['{bad}']")),
            &format!("{ORIGINS_FIELD}[0]"),
        );
    }
}
