use obsr_model::egress::EgressOrigin;

#[test]
fn origin_accepts_only_exact_lowercase_dns_and_nonzero_port() {
    let longest = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    for host in [
        "git.example.org",
        "a-b.example",
        "xn--bcher-kva.example",
        &longest,
    ] {
        let origin = EgressOrigin::new(host.into(), 65535).expect("valid DNS name");
        assert_eq!(origin.host(), host);
        assert_eq!(origin.port(), 65535);
    }
    let oversized_label = format!("{}.example", "a".repeat(64));
    let oversized_host = format!("{longest}a");
    for host in [
        "",
        "localhost",
        "*.example",
        "Git.example",
        "git.example.",
        "git..example",
        "-git.example",
        "git-.example",
        "g_it.example",
        "gít.example",
        "git.example\n",
        "git.example:443",
        "https://git.example",
        "git.example/path",
        "127.0.0.1",
        "0177.0.0.01",
        "0x7f.0x0.0x0.0x1",
        "2130706433",
        "0x7f000001",
        "1.0x",
        "::1",
        "[::1]",
        &oversized_label,
        &oversized_host,
    ] {
        assert!(
            EgressOrigin::new(host.into(), 443).is_err(),
            "accepted {host:?}"
        );
    }
    assert!(EgressOrigin::new("git.example".into(), 0).is_err());
}
