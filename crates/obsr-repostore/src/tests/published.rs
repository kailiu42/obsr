use std::fs;
use std::os::unix::fs::symlink;

use obsr_db::source::meta::FlagSpec;
use obsr_model::types::{FlagKind, FlagState};
use obsr_storage_client::v1::PublishedListEntry;

use super::*;

const INTERNAL: &str = "/v1/published/Test:Core/standard";
const PUBLIC: &str = "/repositories/Test:/Core/standard";
const FIRST: &str = "1-0123456789abcdef";
const SECOND: &str = "2-fedcba9876543210";
const REPOMD: &str = "repodata/repomd.xml";
const APT_FILES: &[&str] = &[
    "Release",
    "Release.gpg",
    "Release.key",
    "InRelease",
    "Packages",
    "Packages.gz",
    "Sources",
    "Sources.gz",
    "amd64/package_1-1_amd64.deb",
    "all/package-data_1-1_all.deb",
    "src/package_1-1.dsc",
    "src/package_1.orig.tar.gz",
    "src/package_1.orig.tar.gz.asc",
    "src/package_1-1.debian.tar.xz",
];
const APK_FILES: &[&str] = &[
    "x86/APKINDEX.tar.gz",
    "x86/signer@example.invalid-665e90ed.rsa.pub",
    "x86/package-1-r0.apk",
];

fn snapshot(fixture: &Fixture, id: i64) -> anyhow::Result<PathBuf> {
    let repo = fixture.dir.path().join("published").join(id.to_string());
    let snap = repo.join(FIRST);
    let tree = snap.join("tree");
    fs::create_dir_all(tree.join("repodata"))?;
    fs::write(snap.join("manifest.json"), "private")?;
    fs::write(tree.join(REPOMD), b"metadata")?;
    fs::write(tree.join("repodata/repomd.xml.asc"), b"signature")?;
    fs::write(tree.join("repodata/repomd.xml.key"), b"public key")?;
    symlink(FIRST, repo.join("current"))?;
    Ok(repo)
}

async fn anonymous(fixture: &Fixture, path: &str) -> Response {
    fixture
        .app
        .clone()
        .oneshot(Request::get(path).body(Body::empty()).expect("request"))
        .await
        .expect("router")
}

async fn request(
    fixture: &Fixture,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> Response {
    if path.starts_with("/v1/published/") {
        return send(&fixture.app, method, path, SERVICE, headers, Body::empty()).await;
    }
    let mut request = Request::builder().method(method).uri(path);
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    fixture
        .app
        .clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("router")
}

#[tokio::test]
async fn published_validators_ranges_and_pinned_reads_survive_a_flip() -> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    let repo = snapshot(&fixture, fixture.target.repository_id)?;
    let first = repo.join(FIRST).join("tree");
    fs::write(first.join("package.rpm"), RPM_1)?;
    fs::write(first.join("replace.rpm"), b"old rpm")?;
    let package = format!("{PUBLIC}/package.rpm");
    let initial = anonymous(&fixture, &package).await;
    assert_eq!(initial.status(), StatusCode::OK);
    assert_eq!(initial.headers()[header::CACHE_CONTROL], "no-cache");
    let package_tag = initial.headers()[header::ETAG].to_str()?.to_owned();
    assert_eq!(bytes(initial).await, RPM_1);
    let old_rpm = anonymous(&fixture, &format!("{PUBLIC}/replace.rpm")).await;
    let old_rpm_tag = old_rpm.headers()[header::ETAG].to_str()?.to_owned();

    let public = format!("{PUBLIC}/{REPOMD}");
    let internal = format!("{INTERNAL}/{REPOMD}");
    let pinned = anonymous(&fixture, &public).await;
    assert_eq!(pinned.status(), StatusCode::OK);
    assert_eq!(pinned.headers()[header::CACHE_CONTROL], "no-cache");
    let etag = pinned.headers()[header::ETAG].to_str()?;
    let modified = &pinned.headers()[header::LAST_MODIFIED];
    assert_eq!(
        modified.to_str()?,
        httpdate::fmt_http_date(fs::metadata(first.join(REPOMD))?.modified()?)
    );
    for path in [&public, &internal] {
        let head = request(&fixture, Method::HEAD, path, &[]).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(head.headers()[header::CONTENT_LENGTH], "8");
        assert_eq!(
            head.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert_eq!(head.headers()[header::ETAG], etag);
        assert_eq!(head.headers()[header::LAST_MODIFIED], *modified);
        assert!(bytes(head).await.is_empty());

        let partial = request(
            &fixture,
            Method::GET,
            path,
            &[("range", "bytes=2-5"), ("if-range", etag)],
        )
        .await;
        assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.headers()[header::CONTENT_RANGE], "bytes 2-5/8");
        assert_eq!(partial.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(bytes(partial).await, "tada");

        let invalid = request(&fixture, Method::GET, path, &[("range", "bytes=8-")]).await;
        assert_eq!(invalid.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(invalid.headers()[header::CONTENT_RANGE], "bytes */8");
        let tags = format!("\"old\", W/{etag}");
        let cached = request(
            &fixture,
            Method::GET,
            path,
            &[("if-none-match", &tags), ("range", "bytes=8-")],
        )
        .await;
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached.headers()[header::ETAG], etag);
        assert_eq!(cached.headers()[header::CACHE_CONTROL], "no-cache");
        assert!(bytes(cached).await.is_empty());
    }

    let second = repo.join(SECOND).join("tree");
    fs::create_dir_all(second.join("repodata"))?;
    fs::write(second.join(REPOMD), b"new data")?;
    fs::write(second.join("replace.rpm"), b"new rpm")?;
    fs::hard_link(first.join("package.rpm"), second.join("package.rpm"))?;
    symlink(SECOND, repo.join("next"))?;
    fs::rename(repo.join("next"), repo.join("current"))?;
    // Old snapshots are still retained for GC, but no route may consult them.
    assert!(first.join("repodata/repomd.xml.asc").is_file());
    for root in [PUBLIC, INTERNAL] {
        let removed = format!("{root}/{REPOMD}.asc");
        let response = request(&fixture, Method::GET, &removed, &[]).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{removed}");
        let replacement = request(
            &fixture,
            Method::GET,
            &format!("{root}/replace.rpm"),
            &[("if-none-match", &old_rpm_tag)],
        )
        .await;
        assert_eq!(replacement.status(), StatusCode::OK);
        assert_ne!(replacement.headers()[header::ETAG], old_rpm_tag);
        assert_eq!(replacement.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(bytes(replacement).await, "new rpm");
    }
    fs::remove_dir_all(repo.join(FIRST))?;
    let new = anonymous(&fixture, &public).await;
    assert_ne!(new.headers()[header::ETAG], etag);
    assert_eq!(bytes(new).await, "new data");
    assert_eq!(bytes(pinned).await, "metadata");
    assert_eq!(bytes(old_rpm).await, "old rpm");
    let linked = anonymous(&fixture, &package).await;
    assert_eq!(linked.headers()[header::ETAG], package_tag);
    assert_eq!(bytes(linked).await, RPM_1);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn published_indexes_are_json_for_services_and_safe_html_for_visitors() -> anyhow::Result<()>
{
    let fixture = Fixture::start().await?;
    let repo = snapshot(&fixture, fixture.target.repository_id)?;
    let root = fixture.download(INTERNAL).await;
    assert_eq!(root.status(), StatusCode::OK);
    assert_eq!(root.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(root.headers()[header::CONTENT_TYPE], "application/json");
    let entries: Vec<PublishedListEntry> = serde_json::from_slice(&bytes(root).await)?;
    let [dir] = entries.as_slice() else {
        anyhow::bail!("only the repodata directory is public");
    };
    assert_eq!(dir.name, "repodata");
    assert!(dir.directory);
    let subdir = fixture.download(&format!("{INTERNAL}/repodata/")).await;
    let entries: Vec<PublishedListEntry> = serde_json::from_slice(&bytes(subdir).await)?;
    assert!(
        entries
            .iter()
            .any(|entry| entry.name == "repomd.xml" && !entry.directory && entry.size == 8)
    );
    for suffix in [".asc", ".key"] {
        let response = anonymous(&fixture, &format!("{PUBLIC}/{REPOMD}{suffix}")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
    }
    let tree = repo.join(FIRST).join("tree");
    for tail in [
        "x86_64/project.db",
        "x86_64/package-1-1-any.pkg.tar.zst.sig",
    ] {
        let path = tree.join(tail);
        fs::create_dir_all(path.parent().context("tree entry parent")?)?;
        fs::write(path, b"published")?;
        for root in [PUBLIC, INTERNAL] {
            let response = fixture.download(&format!("{root}/{tail}")).await;
            assert_eq!(response.status(), StatusCode::OK, "{tail}");
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "no-cache",
                "{tail}"
            );
        }
    }
    fs::write(tree.join("<b>&\"#?.rpm"), "payload")?;
    for path in [PUBLIC.to_owned(), format!("{PUBLIC}/")] {
        let response = anonymous(&fixture, &path).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let body = bytes(response).await;
        let html = std::str::from_utf8(&body)?;
        assert!(html.contains("<base href=\"/repositories/Test:/Core/standard/\">"));
        assert!(html.contains("href=\"repodata/\""));
        assert!(html.contains("href=\"%3Cb%3E%26%22%23%3F.rpm\""));
        assert!(html.contains("&lt;b&gt;&amp;&quot;#?.rpm"));
        assert!(!html.contains("<b>"));
        assert!(!html.contains("manifest.json"));
    }
    let escaped = anonymous(&fixture, &format!("{PUBLIC}/%3Cb%3E%26%22%23%3F.rpm")).await;
    assert_eq!(bytes(escaped).await, "payload");
    fixture.close().await;
    Ok(())
}

async fn assert_format_downloads(fixture: &Fixture, tree: &std::path::Path) -> anyhow::Result<()> {
    for &tail in APT_FILES.iter().chain(APK_FILES) {
        let entry = tree.join(tail);
        fs::create_dir_all(entry.parent().context("published entry parent")?)?;
        // The HTTP routes serve opaque bytes; distinct payloads catch wrong-file responses.
        fs::write(entry, tail)?;
        for root in [PUBLIC, INTERNAL] {
            let path = format!("{root}/{tail}");
            let response = request(fixture, Method::GET, &path, &[]).await;
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "no-cache",
                "{path}"
            );
            let etag = response.headers()[header::ETAG].to_str()?.to_owned();
            assert_eq!(bytes(response).await, tail, "{path}");

            let partial = request(
                fixture,
                Method::GET,
                &path,
                &[("range", "bytes=0-2"), ("if-range", &etag)],
            )
            .await;
            assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT, "{path}");
            assert_eq!(
                partial.headers()[header::CONTENT_RANGE].to_str()?,
                format!("bytes 0-2/{}", tail.len()),
                "{path}"
            );
            assert_eq!(bytes(partial).await, &tail[..3], "{path}");

            let cached = request(fixture, Method::GET, &path, &[("if-none-match", &etag)]).await;
            assert_eq!(cached.status(), StatusCode::NOT_MODIFIED, "{path}");
            assert_eq!(cached.headers()[header::ETAG], etag, "{path}");
            assert_eq!(
                cached.headers()[header::CACHE_CONTROL],
                "no-cache",
                "{path}"
            );
            assert!(bytes(cached).await.is_empty(), "{path}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn published_downloads_enforce_auth_visibility_placement_and_confinement()
-> anyhow::Result<()> {
    let fixture = Fixture::start().await?;
    for path in [INTERNAL.to_owned(), format!("{INTERNAL}/{REPOMD}")] {
        assert_eq!(
            anonymous(&fixture, &path).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        anonymous(&fixture, PUBLIC).await.status(),
        StatusCode::NOT_FOUND
    );
    let repo = snapshot(&fixture, fixture.target.repository_id)?;
    let tree = repo.join(FIRST).join("tree");
    symlink("../manifest.json", tree.join("escape"))?;
    symlink("..", tree.join("parent"))?;
    for tail in [
        "manifest.json",
        "%2e%2e/manifest.json",
        "repodata/..%2f../manifest.json",
        "..%5Cmanifest.json",
        "repodata//repomd.xml",
        "repodata/repomd.xml/",
        "escape",
        "parent/manifest.json",
    ] {
        for root in [PUBLIC, INTERNAL] {
            let path = format!("{root}/{tail}");
            assert_eq!(
                fixture.download(&path).await.status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
    }
    assert_format_downloads(&fixture, &tree).await?;
    let in_release = format!("{PUBLIC}/InRelease");
    let before_hiding = anonymous(&fixture, &in_release).await;
    let etag = before_hiding.headers()[header::ETAG].to_str()?;

    let mut tx = fixture.db().pool().begin().await?;
    let remote = Prpa::new(REMOTE_PROJECT.parse()?, REPO.parse()?, ARCH.parse()?);
    let target = resolve_target(&mut tx, &remote)
        .await?
        .context("remote target")?;
    snapshot(&fixture, target.repository_id)?;
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("local project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    meta.children.flags.push(FlagSpec {
        kind: FlagKind::Access,
        state: FlagState::Disable,
        repository: None,
        arch: Some(ARCH.parse()?),
    });
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    tx.commit().await?;
    for root in [PUBLIC, "/repositories/Test:/Remote/standard"] {
        for path in [root.to_owned(), format!("{root}/{REPOMD}")] {
            assert_eq!(
                anonymous(&fixture, &path).await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                fixture.download(&path).await.status(),
                StatusCode::NOT_FOUND
            );
        }
    }
    for &tail in APT_FILES.iter().chain(APK_FILES) {
        let path = format!("{PUBLIC}/{tail}");
        assert_eq!(
            anonymous(&fixture, &path).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
        assert_eq!(
            fixture.download(&path).await.status(),
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let hidden_cached = request(
        &fixture,
        Method::GET,
        &in_release,
        &[("if-none-match", etag), ("range", "bytes=0-2")],
    )
    .await;
    assert_eq!(hidden_cached.status(), StatusCode::NOT_FOUND);
    let internal_in_release = format!("{INTERNAL}/InRelease");
    assert_eq!(
        anonymous(&fixture, &internal_in_release).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let private_apt = fixture.download(&internal_in_release).await;
    assert_eq!(private_apt.status(), StatusCode::OK);
    assert_eq!(bytes(private_apt).await, "InRelease");

    let remote = fixture.download("/v1/published/Test:Remote/standard").await;
    assert_eq!(remote.status(), StatusCode::MISDIRECTED_REQUEST);
    let private = fixture.download(&format!("{INTERNAL}/{REPOMD}")).await;
    assert_eq!(bytes(private).await, "metadata");
    fixture.close().await;
    Ok(())
}
