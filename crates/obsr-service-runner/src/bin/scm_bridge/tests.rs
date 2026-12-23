use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use obsr_model::scm::{CommitSha, ScmUrl};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use tempfile::TempDir;

use crate::output::Limits;
use crate::wire::{BridgeFailure, BridgeScope, payload_name};
use crate::{asset_proxy, git, output, upstream_url};

fn git_command(root: &Path, args: &[&str]) -> String {
    let output = Command::new("/usr/bin/git")
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.test")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.test")
        .args(args)
        .output()
        .expect("run local Git");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("Git fixture output is UTF-8")
        .trim()
        .to_owned()
}

fn commit_fixture(object_format: &str) -> (TempDir, CommitSha) {
    let repo = tempfile::tempdir().expect("Git fixture");
    let path = repo.path();
    git_command(path, &["init", "--template=", "-b", "main", object_format]);
    fs::create_dir(path.join("pkg")).expect("package directory");
    fs::write(path.join("pkg/hello.spec"), b"Name: hello\n").expect("package recipe");
    git_command(path, &["add", "pkg"]);
    git_command(path, &["commit", "-m", "package sources"]);
    let package_commit = git::head(path).expect("first checkout commit");
    fs::write(path.join("outside"), b"other package changes\n").expect("source file");
    git_command(path, &["add", "outside"]);
    git_command(path, &["commit", "-m", "unrelated change"]);
    (repo, package_commit)
}

fn limits() -> Limits {
    Limits {
        bytes: 16 * 1024,
        files: 12,
        file_bytes: 4096,
    }
}

#[test]
fn root_checkout_commit_is_not_scoped_obsinfo_commit() {
    for format in ["--object-format=sha1", "--object-format=sha256"] {
        let (repo, package_commit) = commit_fixture(format);
        let head = git::head(repo.path()).expect("actual checkout");
        let package_log = git_command(repo.path(), &["log", "-1", "--format=%H", "--", "pkg"]);
        assert_eq!(package_commit.as_str(), package_log);
        assert_ne!(head, package_commit);
        git_command(
            repo.path(),
            &["checkout", "--detach", package_commit.as_str()],
        );
        assert_eq!(
            git::head(repo.path()).expect("pinned checkout"),
            package_commit
        );
    }
}

#[test]
fn package_requires_upstream_marker_and_never_publishes_service_error() {
    let (repo, earlier) = commit_fixture("--object-format=sha1");
    let commit = git::head(repo.path()).expect("checkout commit");
    let stage = tempfile::tempdir().expect("raw bridge output");
    let payload = tempfile::tempdir().expect("staged transfer");
    let raw = stage.path();
    let source: ScmUrl = "https://example.test/repo?noobsinfo"
        .parse()
        .expect("SCM URL");
    fs::write(raw.join("hello.spec"), "Name: hello\n").expect("bridge file");
    fs::write(raw.join("_service_info"), format!("{earlier}\n")).expect("stale upstream marker");
    let prepare = || {
        output::prepare(
            raw,
            payload.path(),
            BridgeScope::Package,
            &source,
            &commit,
            &limits(),
        )
    };
    assert!(matches!(prepare(), Err(BridgeFailure::InvalidResult)));

    fs::write(raw.join("_service_info"), format!("{commit}\n")).expect("correct marker");
    fs::write(raw.join("_service_error"), "private diagnostic").expect("upstream failure");
    assert!(matches!(prepare(), Err(BridgeFailure::FetchFailed)));
    assert!(
        !payload.path().join(payload_name(0)).exists(),
        "partial output was staged"
    );

    fs::remove_file(raw.join("_service_error")).expect("clear failure marker");
    let files = prepare().expect("complete package output");
    let index = files
        .iter()
        .position(|file| file.name == "hello.spec")
        .expect("package artifact");
    assert_eq!(
        fs::read(payload.path().join(payload_name(index))).expect("transferred artifact"),
        b"Name: hello\n"
    );
}

#[test]
fn onlybuild_excludes_xml_but_does_not_excuse_missing_selected_output() {
    let (repo, _) = commit_fixture("--object-format=sha1");
    let commit = git::head(repo.path()).expect("checkout commit");
    let stage = tempfile::tempdir().expect("raw project output");
    let payload = tempfile::tempdir().expect("staged transfer");
    let raw = stage.path();
    let source: ScmUrl = "https://example.test/repo?noobsinfo&onlybuild=pkg"
        .parse()
        .expect("SCM URL");
    fs::write(raw.join("other.info"), format!("{commit}\n")).expect("unselected tree");
    fs::write(raw.join("pkg.info"), format!("{commit}\n")).expect("selected tree");
    let prepare = || {
        output::prepare(
            raw,
            payload.path(),
            BridgeScope::Project,
            &source,
            &commit,
            &limits(),
        )
    };
    assert!(matches!(prepare(), Err(BridgeFailure::InvalidResult)));

    fs::write(raw.join("pkg.xml"), "<package name=\"pkg\"/>").expect("selected definition");
    let files = prepare().expect("complete filtered project output");
    let names: Vec<_> = files.iter().map(|file| file.name.as_str()).collect();
    assert_eq!(names, ["other.info", "pkg.info", "pkg.xml"]);
}

#[test]
fn checks_symlinks_before_the_upstream_helpers_can_follow_them() {
    let (repo, _) = commit_fixture("--object-format=sha1");
    let path = repo.path();
    symlink("hello.spec", path.join("pkg/spec.link")).expect("in-package link");
    git::verify_checkout(path, Some(OsStr::new("pkg"))).expect("safe local link");
    symlink("../outside", path.join("pkg/escaped"))
        .expect("link that escapes the projected package");
    git_command(path, &["add", "pkg"]);
    git_command(path, &["commit", "-m", "tracked links"]);
    assert!(git::verify_checkout(path, Some(OsStr::new("pkg"))).is_err());
}

#[test]
fn bridge_url_preserves_supported_options_without_retention_or_origin_userinfo() {
    let source: ScmUrl = "git+https://git.example.test/repo?subdir=pkg%2Fdemo&arch=x86_64&arch=aarch64&onlybuild=foo%2Bbar&lfs=0&buildtype=dsc&trackingbranch=main&noobsinfo#topic%2Ftest"
        .parse()
        .expect("source URL");
    let arg = upstream_url(&source).expect("fixed bridge URL argument");
    let (url, fragment) = arg.split_once('#').expect("retained fragment");
    let (origin, options) = url.split_once('?').expect("retained options");
    assert_eq!(origin, "git+https://git.example.test/repo");
    assert_eq!(fragment, "topic/test");
    assert_eq!(
        url::form_urlencoded::parse(options.as_bytes())
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect::<Vec<_>>(),
        [
            ("subdir", "pkg/demo"),
            ("lfs", "0"),
            ("arch", "x86_64"),
            ("arch", "aarch64"),
            ("trackingbranch", "main"),
            ("onlybuild", "foo+bar"),
            ("buildtype", "dsc"),
            ("noobsinfo", "1"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
    );
    assert!(
        "https://git.example.test/repo?keepmeta=0"
            .parse::<ScmUrl>()
            .is_err()
    );
}

#[test]
fn exact_tag_reference_does_not_select_same_named_branch() {
    let (repo, tagged) = commit_fixture("--object-format=sha1");
    let origin = repo.path().to_str().expect("UTF-8 fixture path");
    git_command(repo.path(), &["tag", "release", tagged.as_str()]);
    git_command(repo.path(), &["branch", "release"]);
    let checkout = tempfile::tempdir().expect("clone parent");
    let mut args = ["clone", "-b", "refs/tags/release", origin, "fetched"].map(OsString::from);
    git::full_ref_clone(&mut args, OsStr::new(origin));
    let args: Vec<_> = args
        .iter()
        .map(|arg| arg.to_str().expect("UTF-8 argument"))
        .collect();
    git_command(checkout.path(), &args);
    assert_eq!(
        git::head(&checkout.path().join("fetched")).expect("resolved tag"),
        tagged
    );
}

#[test]
fn loopback_accepts_only_connect_authorities() {
    assert_eq!(
        asset_proxy::connect_target(
            "CONNECT assets.example.test:443 HTTP/1.1\r\nHost: ignored\r\n\r\n"
        )
        .expect("valid CONNECT"),
        "assets.example.test:443"
    );
    assert!(
        asset_proxy::connect_target("GET http://assets.example.test/ HTTP/1.1\r\n\r\n").is_err()
    );
    assert!(
        asset_proxy::connect_target("CONNECT assets.example.test:443/path HTTP/1.1\r\n\r\n")
            .is_err()
    );
}

#[test]
fn legacy_asset_client_gets_a_tunnel_through_the_authenticated_tls_proxy() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("TLS proxy fixture socket");
    let address = listener.local_addr().expect("listening address");
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("TLS fixture identity");
    #[expect(deprecated, reason = "Explicitly select the workspace ring provider")]
    let provider = rustls::crypto::ring::default_provider();
    let tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .expect("TLS fixture private key");
    let proxy = asset_proxy::Proxy::new(&format!("https://{address}"), &cert.pem(), "fixture")
        .expect("loopback adapter");
    let remote = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("adapter connection");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("fixture timeout");
        let tls = ServerConnection::new(Arc::new(tls)).expect("TLS fixture session");
        let mut stream = BufReader::new(StreamOwned::new(tls, stream));
        let request = http_head(&mut stream);
        assert_eq!(
            request,
            "CONNECT assets.example.test:443 HTTP/1.1\r\nHost: assets.example.test:443\r\nProxy-Authorization: Basic b2JzcjpmaXh0dXJl\r\n\r\n"
        );
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .expect("open tunnel");
        let mut data = [0; 4];
        stream
            .read_exact(&mut data)
            .expect("read opaque tunnel bytes");
        assert_eq!(&data, b"ping");
        stream
            .get_mut()
            .write_all(b"pong")
            .expect("reply through tunnel");
    });
    let url = proxy.url();
    let mut stream = TcpStream::connect(url.strip_prefix("http://").expect("loopback HTTP"))
        .expect("legacy HTTP connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("fixture timeout");
    stream.write_all(
        b"CONNECT assets.example.test:443 HTTP/1.1\r\nProxy-Authorization: Basic ignored\r\n\r\n",
    ).expect("legacy CONNECT");
    let mut stream = BufReader::new(stream);
    assert_eq!(
        http_head(&mut stream),
        "HTTP/1.1 200 Connection Established\r\n\r\n"
    );
    stream
        .get_mut()
        .write_all(b"ping")
        .expect("send opaque tunnel bytes");
    let mut data = [0; 4];
    stream.read_exact(&mut data).expect("read tunneled reply");
    assert_eq!(&data, b"pong");
    remote.join().expect("proxy fixture");
}

fn http_head(stream: &mut impl BufRead) -> String {
    let mut head = String::new();
    loop {
        let len = stream.read_line(&mut head).expect("HTTP fixture header");
        assert_ne!(len, 0, "peer closed before the end of the header");
        if len == 2 && head.ends_with("\r\n\r\n") {
            return head;
        }
    }
}
