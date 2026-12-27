use std::io::Write;

use obsr_config::{ConfigError, EnvSource, FileSource, LoadOptions, components::ApiConfig, load};
use tempfile::NamedTempFile;

const API: &str = "\
database:
  url: postgresql://obsr@postgres.example.test/obsr
redis:
  url: rediss://valkey.example.test/0
public:
  domain_mode: single
  api_url: https://api.example.test
oidc:
  issuer: https://idp.example.test/realms/obsr
  audiences: [obsr-api]
  clock_skew: 30s
  jwks_cache_ttl: 10m
";

fn load_api(extra: &str) -> Result<ApiConfig, ConfigError> {
    let mut file = NamedTempFile::new().expect("create temporary config file");
    write!(file, "{API}{extra}").expect("write API config");
    load(&LoadOptions {
        file: FileSource::Path(file.path().to_owned()),
        env: EnvSource::None,
        ..LoadOptions::default()
    })
}

fn load_yocto(endpoint: &str, extra: &str) -> Result<ApiConfig, ConfigError> {
    load_api(&format!(
        "yocto:\n  cache:\n    endpoint: {endpoint}\n{extra}"
    ))
}

#[test]
fn yocto_is_optional_and_defaults_to_bounded_reads() {
    assert!(load_api("").expect("API without Yocto").yocto.is_none());
    let yocto = load_yocto("https://cache.example.test/", "")
        .expect("API with Yocto")
        .yocto
        .expect("Yocto config");
    assert_eq!(yocto.cache.endpoint.as_str(), "https://cache.example.test/");
    assert!(yocto.cache.ca_file.is_none());
    assert_eq!(yocto.graph_max_depth, 3);
    assert_eq!(yocto.graph_max_nodes, 200);
    assert_eq!(yocto.sigdiff_max_bytes, 256 * 1024);
    assert_eq!(yocto.artifact_cache_bytes, 64 * 1024 * 1024);
    assert_eq!(yocto.plan_max_bytes, 16 * 1024 * 1024);
    assert_eq!(yocto.diff_archive_max_bytes, 64 * 1024 * 1024);
    assert_eq!(yocto.diff_file_max_bytes, 1024 * 1024);
    assert_eq!(yocto.diff_max_entries, 16_384);
}

#[test]
fn yocto_cache_requires_an_https_origin_and_absolute_ca_path() {
    for endpoint in [
        "http://cache.example.test/",
        "https://cache.example.test/subpath/",
        "https://obsr@cache.example.test/",
        "https://cache.example.test/?key=value#fragment",
    ] {
        let error = load_yocto(endpoint, "").expect_err("invalid cache endpoint");
        assert!(
            error
                .issues()
                .iter()
                .any(|issue| issue.path() == "yocto.cache.endpoint"),
            "{endpoint}: {error}"
        );
    }
    let error = load_yocto("https://cache.example.test/", "    ca_file: cache-ca.crt\n")
        .expect_err("relative CA path");
    assert_eq!(error.issues()[0].path(), "yocto.cache.ca_file");
    load_yocto(
        "https://cache.example.test/",
        "    ca_file: /etc/obsr/cache-ca.crt\n",
    )
    .expect("absolute CA path");
}

#[test]
fn yocto_rejects_out_of_range_limits_but_accepts_boundaries() {
    for (field, value) in [
        ("graph_max_depth", 0),
        ("graph_max_depth", 17),
        ("graph_max_nodes", 0),
        ("graph_max_nodes", 10_001),
        ("sigdiff_max_bytes", 1024 * 1024 + 1),
        ("diff_archive_max_bytes", 256 * 1024 * 1024 + 1),
    ] {
        let error = load_yocto(
            "https://cache.example.test/",
            &format!("  {field}: {value}\n"),
        )
        .expect_err("out-of-range Yocto limit");
        assert_eq!(error.issues()[0].path(), format!("yocto.{field}"));
    }

    for (depth, nodes) in [(1, 1), (16, 10_000)] {
        let yocto = load_yocto(
            "https://cache.example.test/",
            &format!(
                concat!(
                    "  graph_max_depth: {}\n",
                    "  graph_max_nodes: {}\n",
                    "  artifact_cache_bytes: 0\n",
                    "  diff_archive_max_bytes: 268435456\n",
                    "  diff_file_max_bytes: 4096\n",
                    "  sigdiff_max_bytes: 4096\n",
                ),
                depth, nodes
            ),
        )
        .expect("limits at the configured boundaries")
        .yocto
        .expect("Yocto config");
        assert_eq!(yocto.artifact_cache_bytes, 0);
        assert_eq!(yocto.diff_archive_max_bytes, 256 * 1024 * 1024);
        assert_eq!(yocto.diff_file_max_bytes, yocto.sigdiff_max_bytes);
    }
}
