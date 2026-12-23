use obsr_model::scm::{
    CommitSha, CredentialName, CredentialScope, GitRef, ScmBuildType, ScmError, ScmUrl,
};
use obsr_model::yocto::LayerPath;
use proptest::prelude::*;

#[test]
fn normalizes_transport_without_losing_scm_values() {
    for (input, repository) in [
        (
            "git+https://Git.Example:443/team/meta.git?subdir=meta%2Fboard#refs%2Ftags/v1",
            "https://git.example/team/meta.git",
        ),
        (
            "ssh://git@Git.Example:22/team/meta.git?subdir=meta/board#refs/tags/v1",
            "https://git.example/team/meta.git",
        ),
        (
            "git@Git.Example:team/meta.git?subdir=meta%2Fboard#refs%2Ftags/v1",
            "https://git.example/team/meta.git",
        ),
        (
            "https://Git.Example:8443/team/meta.git?subdir=meta/board#refs/tags/v1",
            "https://git.example:8443/team/meta.git",
        ),
    ] {
        let url = ScmUrl::parse(input).expect("valid repository URL");
        assert_eq!(url.as_str(), input);
        assert_eq!(url.repository_url(), repository);
        assert_eq!(url.git_ref().map(GitRef::as_str), Some("refs/tags/v1"));
        assert_eq!(url.subdir().map(LayerPath::as_str), Some("meta/board"));
        assert!(url.for_layer().is_ok(), "{input}");
    }
}

#[test]
fn accepts_scp_style_addresses_without_scm_options() {
    for path in ["team/meta.git", "~user/meta.git"] {
        let input = format!("git@Git.Example:{path}");
        let url = ScmUrl::parse(&input).expect("valid SCP-style address");
        assert_eq!(url.as_str(), input);
        assert_eq!(url.repository_url(), format!("https://git.example/{path}"));
        assert_eq!(url.git_ref(), None);
        assert_eq!(url.subdir(), None);
    }
}

#[test]
fn debug_distinguishes_urls_without_revealing_them() {
    let original =
        "ssh://private-user@private-host.test/private-repo?subdir=private-layer#private-ref";
    let changed =
        "ssh://private-user@private-host.test/private-repo?subdir=private-layer#other-ref";
    let url = ScmUrl::parse(original).expect("valid original URL");
    let changed = ScmUrl::parse(changed).expect("valid changed URL");
    let debug = format!("{url:?}");
    assert_ne!(debug, format!("{changed:?}"));
    for private_value in [
        original,
        "private-user",
        "private-host.test",
        "private-repo",
        "private-layer",
        "private-ref",
    ] {
        assert!(!debug.contains(private_value));
    }
}

#[test]
fn transport_errors_do_not_echo_untrusted_values() {
    for invalid in [
        "http://example.test/private",
        " https://example.test/private",
        "https://example.test/pri\tvate",
        "https://example.test/pri\u{2003}vate",
        "https://secret@example.test/private",
        "https://@example.test/private",
        "git+https://user:secret@example.test/private",
        "ssh://user:secret@example.test/private",
        "ssh://user@example.test:443/private",
        "ssh://user@example.test:2222/private",
        "https:///example.test/private",
        "https://example.test/team%2Fprivate",
        "https://example.test/team%5cprivate",
        "https://example.test/team\\private",
        "https://example.test/team%zzprivate",
        "git@:private",
        "git@example.test:",
        "git@example.test:?subdir=private",
        "git@example.test:#main",
        "git@example.test:/team/private",
        "git@example.test:2222/team/private",
        "git@example.test:22/private",
        "git@example.test:2222",
        "git@example.test:~/private",
        "git:secret@example.test:private",
        "git@user@example.test:private",
        "alice@example.test:private",
        "example.test:private",
        "git@example.test/x:private",
        "git@example.test?x:private",
        "git@example.test#x:private",
        "git@[example.test:2222]:private",
        "git@[::1]:private",
        "git@example.test:team%2Fprivate",
        "git@example.test:team\\private",
        "git@example.test:team/pri vate",
    ] {
        let error = ScmUrl::parse(invalid).expect_err(invalid);
        assert_eq!(error, ScmError::Url, "{invalid}");
        assert!(!error.to_string().contains("secret"));
        assert!(!format!("{error:?}").contains("private"));
    }
}

#[test]
fn validates_options_before_selecting_the_layer_subset() {
    let url = ScmUrl::parse(concat!(
        "https://git.example/meta?lfs=0&arch=x86_64&arch=aarch64",
        "&trackingbranch=refs%2Fheads%2Fmain&onlybuild=hello&onlybuild=world%2Bdemo",
        "&buildtype=spec&buildtype=dsc&buildtype=fedpkg&buildtype=golang&noobsinfo"
    ))
    .expect("valid legacy options");
    assert!(!url.lfs_enabled());
    let options = url.options();
    assert_eq!(options.arch(), ["x86_64", "aarch64"]);
    assert_eq!(
        options.tracking_branch().map(GitRef::as_str),
        Some("refs/heads/main")
    );
    assert_eq!(options.only_build(), ["hello", "world+demo"]);
    assert_eq!(
        options.build_types(),
        [
            ScmBuildType::Spec,
            ScmBuildType::Dsc,
            ScmBuildType::Fedpkg,
            ScmBuildType::Golang
        ]
    );
    assert!(options.no_obs_info());
    assert_eq!(url.for_layer(), Err(ScmError::LayerOptions));
    for suffix in ["", "?lfs", "?lfs=anything", "?lfs=false"] {
        let url = ScmUrl::parse(&format!("https://git.example/meta{suffix}")).expect("valid LFS");
        assert!(url.lfs_enabled());
        if !suffix.is_empty() {
            assert_eq!(url.for_layer(), Err(ScmError::LayerOptions));
        }
    }
    for (query, expected) in [
        ("keepmeta=0", ScmError::KeepMeta),
        ("auth_token=secret", ScmError::UnknownOption),
        ("%FF=x", ScmError::Option),
        ("%0A=x", ScmError::Option),
        ("lfs=0&%6cfs=1", ScmError::Option),
        ("noobsinfo&noobsinfo=0", ScmError::Option),
        ("subdir=meta&subdir=other", ScmError::Option),
        ("subdir=meta%2F%2e%2e", ScmError::Option),
        ("trackingbranch=main&trackingbranch=next", ScmError::Option),
        ("onlybuild=%00secret", ScmError::Option),
        ("buildtype=apk", ScmError::Option),
    ] {
        for base in ["https://git.example/meta", "git@git.example:meta"] {
            let error = ScmUrl::parse(&format!("{base}?{query}")).expect_err("invalid SCM option");
            assert_eq!(error, expected, "{base}?{query}");
            assert!(!error.to_string().contains("secret"));
        }
    }
    let url = ScmUrl::parse("git@git.example:meta?lfs=0").expect("valid legacy LFS option");
    assert!(!url.lfs_enabled());
    assert_eq!(url.for_layer(), Err(ScmError::LayerOptions));
    assert_eq!(
        ScmUrl::parse("git@git.example:meta#refs%2Fheads%2F.."),
        Err(ScmError::GitRef)
    );
}

#[test]
fn scope_uses_effective_transport_and_whole_path_segments() {
    let scope = CredentialScope::new("GIT.Example", 443, "/%74eam/").expect("valid scope");
    assert_eq!(scope.host(), "git.example");
    assert_eq!(scope.path_prefix(), "/team");
    for (input, allowed) in [
        ("https://git.example:443/team", true),
        ("https://git.example/team/", true),
        ("ssh://git@git.example:22/team/meta.git", true),
        ("https://git.example/%74eam/meta.git", true),
        ("https://git.example/teamish/meta.git", false),
        ("https://git.example.evil/team/meta.git", false),
        ("https://git.example:8443/team/meta.git", false),
        ("https://git.example/x/%2e%2e/team", false),
        ("https://git.example/team/%252e%252e/meta.git", false),
        ("https://git.example/team//meta.git", false),
        ("https://git.example/team/dir;param/meta.git", false),
        ("git@git.example:team/meta.git", true),
        ("git@git.example:%74eam/meta.git", true),
        ("git@git.example:teamish/meta.git", false),
        ("git@git.example.evil:team/meta.git", false),
        ("git@git.example:x/%2e%2e/team/meta.git", false),
        ("git@git.example:team//meta.git", false),
        ("git@git.example:team/a:b", false),
    ] {
        assert_eq!(
            scope.allows(&ScmUrl::parse(input).expect(input)),
            allowed,
            "{input}"
        );
    }
    let custom_port = CredentialScope::new("git.example", 8443, "/team").expect("valid scope");
    let scp = ScmUrl::parse("git@git.example:team/meta.git").expect("valid SCP-style address");
    assert!(!custom_port.allows(&scp));
    let root = CredentialScope::new("git.example", 443, "/").expect("valid root scope");
    assert!(root.allows(&ScmUrl::parse("https://git.example/").expect("valid root URL")));
    for path in [
        "",
        "team",
        "//",
        "/team//",
        "/team/../elsewhere",
        "/%2fteam",
        "/%255cteam",
    ] {
        assert!(
            CredentialScope::new("git.example", 443, path).is_err(),
            "{path}"
        );
    }
    for host in [
        "git.example:443",
        "git.example/",
        "git.example\\evil",
        "user@git.example",
    ] {
        assert!(CredentialScope::new(host, 443, "/").is_err(), "{host}");
    }
    assert!(CredentialScope::new("git.example", 0, "/").is_err());
}

#[test]
fn validates_git_and_credential_names() {
    for git_ref in [
        "main",
        "refs/tags/release.1",
        "refs/heads/feature/x",
        "HEAD",
    ] {
        assert_eq!(
            git_ref.parse::<GitRef>().expect("valid ref").as_str(),
            git_ref
        );
    }
    for git_ref in [
        "",
        "-",
        "-HEAD",
        "@",
        "a@{1}",
        "a..b",
        "foo.",
        ".foo",
        "a/foo.lock",
        "a/.foo",
        "a//b",
        "/a",
        "a/",
        "a b",
        "a\u{7f}",
        "a^b",
        "a\\b",
    ] {
        assert!(git_ref.parse::<GitRef>().is_err(), "{git_ref:?}");
    }
    for hash in ["a".repeat(40), "0".repeat(64)] {
        assert_eq!(hash.parse::<CommitSha>().expect("valid SHA").as_str(), hash);
    }
    for hash in [
        "a".repeat(39),
        "a".repeat(41),
        "A".repeat(40),
        "g".repeat(64),
    ] {
        assert!(hash.parse::<CommitSha>().is_err(), "{hash}");
    }
    for name in ["prod-01", "scm.prod.example", "01"] {
        assert_eq!(
            name.parse::<CredentialName>().expect("valid name").as_str(),
            name
        );
    }
    for name in ["", ".", "Prod", "prod..git", "a.-b", "a-.b", "a_b", "a/b"] {
        assert!(name.parse::<CredentialName>().is_err(), "{name}");
    }
}

proptest! {
    #[test]
    fn arbitrary_scm_strings_and_utf8_bytes_do_not_panic(
        input in any::<String>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = ScmUrl::parse(&input);
        let _ = ScmUrl::parse(&format!("git@{input}"));
        let _ = input.parse::<GitRef>();
        let _ = input.parse::<CommitSha>();
        let _ = input.parse::<CredentialName>();
        let _ = CredentialScope::new(&input, 443, "/");
        let _ = CredentialScope::new("example.test", 443, &input);
        if let Ok(valid) = std::str::from_utf8(&bytes) {
            let _ = ScmUrl::parse(valid);
        }
    }

    #[test]
    fn scp_style_addresses_match_equivalent_ssh_urls(
        host in "[a-zA-Z][a-zA-Z0-9]{0,10}\\.example",
        prefix in "[a-z][a-z0-9_-]{0,15}",
        repo in "[a-z][a-z0-9_.-]{0,15}\\.git",
        git_ref in "[a-z][a-z0-9_-]{0,15}",
    ) {
        let scope = CredentialScope::new(&host, 443, &format!("/{prefix}"))
            .expect("valid scope");
        for segment in ["dir", "%64ir", "%252e", ".", "..", "%2e%2e", ""] {
            let suffix = format!("{prefix}/{segment}/{repo}?subdir=meta%2Fboard#refs/tags/{git_ref}");
            let input = format!("git@{host}:{suffix}");
            let scp = ScmUrl::parse(&input).expect("valid SCP-style address");
            let ssh = ScmUrl::parse(&format!("ssh://git@{host}/{suffix}"))
                .expect("valid SSH URL");
            prop_assert_eq!(scp.as_str(), input.as_str());
            prop_assert_eq!(scp.repository_url(), ssh.repository_url());
            prop_assert_eq!(scp.host(), ssh.host());
            prop_assert_eq!(scp.port(), ssh.port());
            prop_assert_eq!(scp.git_ref(), ssh.git_ref());
            prop_assert_eq!(scp.options(), ssh.options());
            prop_assert_eq!(scope.allows(&scp), scope.allows(&ssh), "{}", input);
        }
    }

    #[test]
    fn legal_urls_are_stable_and_respect_scope_boundaries(
        host in "[a-z][a-z0-9]{0,10}\\.example",
        prefix in "[a-z][a-z0-9_-]{0,15}",
        repo in "[a-z][a-z0-9_.-]{0,15}\\.git",
        git_ref in "[a-z][a-z0-9_-]{0,15}",
        port in 1u16..=65535,
    ) {
        let input = format!("git+https://{host}:{port}/{prefix}/{repo}?subdir=meta#refs/tags/{git_ref}");
        let url = ScmUrl::parse(&input).expect("constructed legal URL");
        prop_assert_eq!(&ScmUrl::parse(url.as_str()).expect("reparse input"), &url);
        let canonical = ScmUrl::parse(url.repository_url()).expect("reparse transport");
        prop_assert_eq!(canonical.repository_url(), url.repository_url());
        let scope = CredentialScope::new(&host, port, &format!("/{prefix}"))
            .expect("constructed legal scope");
        prop_assert!(scope.allows(&url));
        prop_assert!(scope.allows(&canonical));
        let sibling = ScmUrl::parse(&format!("https://{host}:{port}/{prefix}-other/{repo}"))
            .expect("constructed sibling URL");
        prop_assert!(!scope.allows(&sibling));
    }
}
