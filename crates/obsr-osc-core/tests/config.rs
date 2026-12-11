use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use obsr_osc_core::config::{Config, ConfigError, TokenMode};

fn fixture(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/config-upstream")
        .join(file)
}

fn write_config(path: &Path, url: &str) {
    fs::write(path, format!("[general]\napiurl = {url}\n")).expect("write test oscrc");
}

#[test]
fn reads_pinned_upstream_configs() {
    let config = Config::load_with_env(Some(&fixture("minimal.oscrc")), None, &[], None, |_| None)
        .expect("load upstream localhost fixture");
    assert_eq!(config.active.apiurl.as_str(), "http://localhost/");
    assert!(config.active.allow_http);
    assert_eq!(config.warnings.len(), 1);

    let config = Config::load_with_env(
        Some(&fixture("example.oscrc")),
        Some("obs"),
        &[],
        None,
        |_| None,
    )
    .expect("load upstream example by alias");
    let host = &config.active;
    assert_eq!(host.apiurl.as_str(), "https://api.opensuse.org/");
    assert_eq!(host.headers["authorization"], "Basic QWRtaW46b3BlbnN1c2U=");
    assert_eq!(host.headers["x-foo"], "Bar");
    assert_eq!(
        host.cafile.as_deref(),
        Some(Path::new("/path/to/custom_cacert.pem"))
    );
    assert_eq!(
        host.capath.as_deref(),
        Some(Path::new("/path/to/custom_cacert.d/"))
    );
    assert!(host.sslcertck);
    assert_eq!(host.http_retries, 3);
    assert_eq!(host.client_id, "obsr-osc");
    assert_eq!(host.scopes, ["openid", "offline_access"]);
    assert!(host.default_scopes);
    assert_eq!(host.token_store, TokenMode::Auto);
    assert_eq!(host.login_claim, "preferred_username");
    assert!(!host.device_qr);
    assert!(host.issuer.is_none());
    assert!(host.client_secret_file.is_none());
    assert_eq!(
        config.extra("general", "build-root"),
        Some("/var/tmp/build-root/%(repo)s-%(arch)s")
    );
    assert_eq!(config.extra("https://api.opensuse.org", "pass"), None);
    let [warning] = config.warnings.as_slice() else {
        panic!("expected one warning for all legacy options");
    };
    assert!(warning.contains("credentials_mgr_class"));
    assert!(!warning.contains("PlaintextConfigFileCredentialsManager"));
    assert!(!format!("{config:?} {:?}", host.headers).contains("QWRtaW46"));
}

#[test]
fn reads_oscrc_values_with_continuations_without_interpolation() {
    let temp = tempfile::tempdir().expect("create test directory");
    let path = temp.path().join("oscrc");
    fs::write(
        &path,
        "[general]\nApiUrl: https://example.test/prefix/// ; explanation\n\
         [https://example.test/prefix]\n\
         REM ignore this comment\n\
         oidc_client_id = literal%name;part\t; comment\n\
         oidc_issuer = \"\" ; permit discovery\n\
         oidc_scopes = \"\"\n\
         http_headers =\n    X-Label: %(arch)s;literal\n\
         ; ignore this comment\n    X-Label: second ; remove this comment\n\
         oidc_device_qr = YeS\n\
         oidc_login_claim = sub\n\
         oidc_client_secret_file = ~/secret\n\
         sslcertck = OFF\n\
         http_retries = 7",
    )
    .expect("write multiline oscrc");
    let config = Config::load_with_env(Some(&path), None, &[], None, |key| {
        (key == "HOME").then(|| temp.path().as_os_str().to_owned())
    })
    .expect("load multiline oscrc");
    let host = config.active;
    assert_eq!(host.apiurl.as_str(), "https://example.test/prefix");
    assert_eq!(host.client_id, "literal%name;part");
    assert!(host.issuer.is_none());
    assert!(host.scopes.is_empty());
    assert!(!host.default_scopes);
    let labels: Vec<_> = host.headers.get_all("x-label").iter().collect();
    assert_eq!(labels, ["%(arch)s;literal", "second"]);
    assert!(host.device_qr);
    assert_eq!(host.login_claim, "sub");
    assert_eq!(host.client_secret_file, Some(temp.path().join("secret")));
    assert!(!host.sslcertck);
    assert_eq!(host.http_retries, 7);
}

#[test]
fn general_options_apply_overrides_without_changing_host_selection() {
    let temp = tempfile::tempdir().expect("create oscrc directory");
    let path = temp.path().join("oscrc");
    fs::write(
        &path,
        "[general]\napiurl=https://active.test\nexclude_glob=*.tmp #*#\n\
         do_package_tracking=yes\nproject_separator=.\n\
         [https://active.test]\n[https://other.test/prefix]\naliases=other",
    )
    .expect("write oscrc");
    let config = Config::load_with_env(
        Some(&path),
        None,
        &["DO_PACKAGE_TRACKING=on".into(), "include_files=\"\"".into()],
        None,
        |name| match name {
            "OSC_DO_PACKAGE_TRACKING" => Some("0".into()),
            "OSC_PROJECT_SEPARATOR" => Some("_".into()),
            "OSC_INCLUDE_FILES" => Some("*.spec".into()),
            _ => None,
        },
    )
    .expect("load general overrides");
    assert!(config.general.do_package_tracking);
    assert!(config.general.include_files.is_empty());
    assert_eq!(config.general.project_separator, "_");
    assert_eq!(config.general.exclude_glob, ["*.tmp", "#*#"]);
    assert_eq!(
        config
            .trusted_host("other")
            .expect("alias")
            .expect("host")
            .apiurl
            .as_str(),
        "https://other.test/prefix"
    );
    assert!(
        config
            .trusted_host("https://unconfigured.test")
            .expect("valid URL")
            .is_none()
    );
}

#[test]
fn trusts_sections_explicit_selection_and_the_effective_default() {
    let temp = tempfile::tempdir().expect("create oscrc directory");
    let path = temp.path().join("oscrc");
    fs::write(
        &path,
        "[general]\napiurl=https://default.test/prefix\n\
         [https://section.test]\naliases=section\n",
    )
    .expect("write oscrc");

    for (env_default, expected_default) in [
        (None, "https://default.test/prefix"),
        (Some("https://env.test/"), "https://env.test/"),
    ] {
        let config = Config::load_with_env(
            Some(&path),
            Some("https://explicit.test"),
            &[],
            Some("https://wc.test"),
            |key| match key {
                "OSC_APIURL" => env_default.map(Into::into),
                _ => None,
            },
        )
        .expect("load oscrc with explicit selection");
        for (selector, persistent) in [
            ("section", true),
            ("https://section.test/", true),
            (expected_default, true),
            ("https://explicit.test/", false),
        ] {
            let host = config.trusted_host(selector).unwrap().expect(selector);
            assert_eq!(config.is_persistent(&host.apiurl), persistent, "{selector}");
        }
        assert!(config.trusted_host("https://wc.test").unwrap().is_none());
        if env_default.is_some() {
            assert!(
                config
                    .trusted_host("https://default.test/prefix")
                    .unwrap()
                    .is_none()
            );
        }
    }
}

#[test]
fn working_copy_selection_does_not_confer_trust() {
    let temp = tempfile::tempdir().expect("create oscrc directory");
    let path = temp.path().join("oscrc");
    let wc = "https://wc.test/prefix";
    write_config(&path, "https://default.test");
    let config = Config::load_with_env(Some(&path), None, &[], Some(wc), |_| None)
        .expect("load working-copy URL");
    assert_eq!(config.active.apiurl.as_str(), wc);
    assert!(config.trusted_host(wc).unwrap().is_none());
    assert!(!config.is_persistent(&config.active.apiurl));

    write_config(&path, "https://wc.test/prefix///");
    let config = Config::load_with_env(Some(&path), None, &[], Some(wc), |_| None)
        .expect("load working-copy URL matching the default");
    assert_eq!(
        config.trusted_host(wc).unwrap().unwrap().apiurl,
        config.active.apiurl
    );
    assert!(config.is_persistent(&config.active.apiurl));
}

#[test]
fn explicit_selection_ignores_an_invalid_inactive_default() {
    let temp = tempfile::tempdir().expect("create oscrc directory");
    let path = temp.path().join("oscrc");
    write_config(&path, "not a URL");
    let config = Config::load_with_env(
        Some(&path),
        Some("https://explicit.test"),
        &[],
        None,
        |_| None,
    )
    .expect("valid explicit selector takes precedence");
    assert!(
        config
            .trusted_host("https://explicit.test")
            .unwrap()
            .is_some()
    );
}

#[test]
fn locates_oscrc_in_order_without_masking_read_errors() {
    let temp = tempfile::tempdir().expect("create temporary home");
    let home = temp.path();
    let oscrc = home.join(".oscrc");
    let xdg = home.join(".custom-config");
    let xdg_osc = xdg.join("osc");
    fs::create_dir_all(&xdg_osc).expect("create custom XDG config directory");
    let xdg_oscrc = xdg_osc.join("oscrc");
    let default_xdg = home.join(".config/osc");
    fs::create_dir_all(&default_xdg).expect("create default XDG config directory");
    let default_xdg = default_xdg.join("oscrc");
    let env_override = home.join("env-oscrc");
    let explicit = home.join("explicit-oscrc");
    let get_env = |key: &str| -> Option<OsString> {
        match key {
            "HOME" => Some(home.as_os_str().to_owned()),
            "XDG_CONFIG_HOME" => Some("~/.custom-config".into()),
            _ => None,
        }
    };
    let with_override = |key: &str| {
        if key == "OSC_CONFIG" {
            Some(env_override.as_os_str().to_owned())
        } else {
            get_env(key)
        }
    };

    let error = Config::load_with_env(None, None, &[], None, get_env)
        .expect_err("missing implicit config still needs an API URL");
    assert_eq!(
        error.to_string(),
        "Could not determine apiurl, use -A/--apiurl to specify one"
    );
    let config = Config::load_with_env(None, None, &[], Some("https://wc.test"), get_env)
        .expect("working-copy API URL needs no oscrc");
    assert_eq!(config.active.apiurl.as_str(), "https://wc.test/");

    write_config(&oscrc, "https://legacy.test");
    let config = Config::load_with_env(None, None, &[], None, get_env).expect("use legacy oscrc");
    assert_eq!(config.active.apiurl.as_str(), "https://legacy.test/");
    assert!(config.warnings.is_empty());

    write_config(&xdg_oscrc, "https://xdg.test");
    let config = Config::load_with_env(None, None, &[], None, get_env).expect("use XDG oscrc");
    assert_eq!(config.active.apiurl.as_str(), "https://xdg.test/");
    assert!(config.warnings[0].contains("ignoring"));
    assert!(config.warnings[0].contains(".oscrc"));

    write_config(&default_xdg, "https://default-xdg.test");
    let config = Config::load_with_env(None, None, &[], None, |key| {
        (key == "HOME").then(|| home.as_os_str().to_owned())
    })
    .expect("use default XDG oscrc");
    assert_eq!(config.active.apiurl.as_str(), "https://default-xdg.test/");

    let error = Config::load_with_env(None, None, &[], None, with_override)
        .expect_err("missing OSC_CONFIG must not fall through to XDG");
    assert!(matches!(error, ConfigError::Read { path, .. } if path == env_override));

    write_config(&env_override, "https://env-config.test");
    write_config(&explicit, "https://explicit.test");
    let config =
        Config::load_with_env(None, None, &[], None, with_override).expect("use OSC_CONFIG");
    assert_eq!(config.active.apiurl.as_str(), "https://env-config.test/");
    assert!(config.warnings.is_empty());

    let config = Config::load_with_env(
        Some(Path::new("~/explicit-oscrc")),
        None,
        &[],
        None,
        with_override,
    )
    .expect("use explicit file instead of OSC_CONFIG");
    assert_eq!(config.active.apiurl.as_str(), "https://explicit.test/");

    let missing = home.join("missing");
    let error = Config::load_with_env(Some(&missing), None, &[], None, with_override)
        .expect_err("missing --config must not fall through to OSC_CONFIG");
    assert!(matches!(error, ConfigError::Read { path, .. } if path == missing));

    fs::write(&xdg_oscrc, [0xff]).expect("write invalid UTF-8");
    let error = Config::load_with_env(None, None, &[], None, get_env)
        .expect_err("unreadable XDG oscrc must not fall through to legacy");
    assert!(matches!(error, ConfigError::Read { path, .. } if path == xdg_oscrc));
}

#[test]
fn resolves_apiurl_and_active_host_overrides() {
    let temp = tempfile::tempdir().expect("create test directory");
    let path = temp.path().join("oscrc");
    fs::write(
        &path,
        "[general]\napiurl = first\nhttp_retries = 8\n\
         [https://first.test]\naliases = first\nuser = old\n\
         [https://second.test/path/]\naliases = work-site, other\n\
         oidc_client_id = oscrc-client\noidc_scopes = openid, email\n\
         oidc_token_store = keyring\noidc_issuer = https://identity.test/realm\n\
         [http://legacy.test]\npass = old",
    )
    .expect("write test oscrc");
    let env_value = |key: &str| {
        let value = match key {
            "OSC_APIURL" => "work-site",
            "OSC_OIDC_CLIENT_ID" => "active-client",
            "OSC_HOST_WORK_SITE_OIDC_CLIENT_ID" => "second-client",
            "OSC_HOST_WORK_SITE_OIDC_DEVICE_QR" => "ON",
            "OSC_HOST_OTHER_OIDC_DEVICE_QR" => "false",
            "OSC_HOST_WORK_SITE_HTTP_RETRIES" => "5",
            "OSC_HTTP_RETRIES" => "6",
            _ => return None,
        };
        Some(value.into())
    };
    let config = Config::load_with_env(Some(&path), None, &[], None, |_| None)
        .expect("default to oscrc alias");
    assert_eq!(config.active.apiurl.as_str(), "https://first.test/");
    assert_eq!(config.active.http_retries, 8);
    assert_eq!(config.warnings.len(), 1);

    let config = Config::load_with_env(Some(&path), None, &[], None, env_value)
        .expect("environment API URL precedes oscrc");
    assert_eq!(config.active.apiurl.as_str(), "https://second.test/path");
    assert_eq!(config.active.client_id, "active-client");
    assert_eq!(config.active.token_store, TokenMode::Keyring);
    assert_eq!(config.active.scopes, ["openid", "email"]);
    assert_eq!(
        config.active.issuer.as_ref().map(url::Url::as_str),
        Some("https://identity.test/realm")
    );
    assert!(config.active.device_qr);
    assert_eq!(config.active.http_retries, 5);
    assert!(
        config.warnings.is_empty(),
        "inactive legacy sections are silent"
    );

    let config = Config::load_with_env(Some(&path), None, &[], Some("other"), env_value)
        .expect("working-copy API URL may be an alias");
    assert_eq!(config.active.apiurl.as_str(), "https://second.test/path");
    let config = Config::load_with_env(
        Some(&path),
        None,
        &[],
        Some("https://FIRST.test///"),
        env_value,
    )
    .expect("working-copy API URL precedes the environment");
    assert_eq!(config.active.apiurl.as_str(), "https://first.test/");
    assert_eq!(config.active.client_id, "active-client");
    assert_eq!(config.active.http_retries, 6);
    assert_eq!(config.hosts[1].client_id, "second-client");

    let overrides = [
        "apiurl=other".to_owned(),
        "oidc_client_id=earlier".to_owned(),
        "oidc_client_id=cli".to_owned(),
        "oidc_token_store=file".to_owned(),
        "http_headers=Authorization: Basic abc=".to_owned(),
    ];
    let config = Config::load_with_env(Some(&path), None, &overrides, Some("first"), env_value)
        .expect("--setopt overrides working copy and environment");
    assert_eq!(config.active.apiurl.as_str(), "https://second.test/path");
    assert_eq!(config.active.client_id, "cli");
    assert_eq!(config.active.token_store, TokenMode::File);
    assert_eq!(config.active.headers["authorization"], "Basic abc=");
    let config = Config::load_with_env(Some(&path), Some("first"), &overrides, None, env_value)
        .expect("-A overrides --setopt apiurl");
    assert_eq!(config.active.apiurl.as_str(), "https://first.test/");
    assert!(config.hosts[1].headers.is_empty());
}

#[test]
fn reports_ini_errors_with_line_numbers_and_no_secret_values() {
    let temp = tempfile::tempdir().expect("create test directory");
    let path = temp.path().join("oscrc");
    for (contents, line, reason) in [
        ("[general]\n[general]\n", 2, "duplicate section"),
        ("[DEFAULT]\n[DEFAULT]\n", 2, "duplicate section"),
        (
            "[general]\nPass=secret\npass=other\n",
            3,
            "duplicate option",
        ),
        ("unparsed-secret\n", 1, "option before any section"),
    ] {
        fs::write(&path, contents).expect("write invalid oscrc");
        let error = Config::load_with_env(Some(&path), Some("https://test"), &[], None, |_| None)
            .expect_err("reject invalid INI");
        let display = error.to_string();
        assert!(
            matches!(error, ConfigError::Ini { line: found_line, reason: found_reason, .. }
            if found_line == line && found_reason == reason)
        );
        assert!(!display.contains("secret"));
    }
}

#[test]
fn rejects_invalid_high_priority_options_without_falling_back() {
    for (args, option) in [
        (["sslcertck=maybe"], "sslcertck"),
        (["http_retries=-1"], "http_retries"),
        (["oidc_token_store=unavailable"], "oidc_token_store"),
        (["oidc_issuer=identity.test"], "oidc_issuer"),
        (["http_headers=secret-invalid-header"], "http_headers"),
    ] {
        let error = Config::load_with_env(
            None,
            Some("https://example.test"),
            &args.map(str::to_owned),
            None,
            |_| None,
        )
        .expect_err("reject invalid typed option");
        let display = error.to_string();
        assert!(
            matches!(error, ConfigError::InvalidOption { option: found, .. } if found == option)
        );
        assert!(!display.contains("secret-invalid-header"));
    }
    assert!(matches!(
        Config::load_with_env(None, Some("http://example.test"), &[], None, |_| None),
        Err(ConfigError::PlainHttp(_))
    ));
    let secret_url = "https://user:secret@example.test";
    let error = Config::load_with_env(None, Some(secret_url), &[], Some("https://wc.test"), |_| {
        None
    })
    .expect_err("reject credentialed CLI URL instead of falling back to working copy");
    assert!(matches!(error, ConfigError::InvalidApiUrl));
    assert!(!error.to_string().contains(secret_url));
    assert!(matches!(
        Config::load_with_env(
            None,
            Some("https://example.test"),
            &["bad".to_owned()],
            None,
            |_| None
        ),
        Err(ConfigError::Setopt)
    ));
}
