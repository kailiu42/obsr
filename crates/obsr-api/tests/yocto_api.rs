#[path = "support/source.rs"]
pub mod support;

use std::num::NonZeroUsize;

use axum::http::{Method, StatusCode, header};
use obsr_model::xml;
use serde::Deserialize;
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const CONFIG: &str = "/source/Compose/_yocto";
const HISTORY: &str = "/source/Compose/_yocto/history";
const COMPOSE_META: &str = r#"<project><person userid="alice" role="maintainer"/></project>"#;
const BASE_YAML: &str = "\
version: 1
release: kirkstone
bitbake: { project: Tool }
distro: poky
repositories: { standard: { machine: qemux86 } }
targets: [core-image-minimal]
";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

async fn meta(api: &SourceApi, project: &str, content: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{project}/_meta"),
        Some(ADMIN),
        content.to_owned(),
    )
    .await
    .assert_ok();
}

async fn command(
    api: &SourceApi,
    project: &str,
    command: &str,
    actor: Option<&str>,
) -> TestResponse {
    api.call(
        Method::POST,
        &format!("/source/{project}/_yocto?cmd={command}"),
        actor,
        "",
    )
    .await
}

async fn setrole(api: &SourceApi, project: &str, role: &str) {
    command(api, project, &format!("setrole&role={role}"), Some(ADMIN))
        .await
        .assert_ok();
}

async fn setup_composition(api: &SourceApi) {
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    api.call(Method::GET, "/source", Some(BOB), "")
        .await
        .assert_status(StatusCode::OK);
    meta(api, "Compose", COMPOSE_META).await;
    setrole(api, "Compose", "composition").await;
    meta(api, "Tool", "<project/>").await;
    setrole(api, "Tool", "bitbake").await;
}

fn pinned(project: &str) -> String {
    format!("{BASE_YAML}pins: {{ {project}: '{COMMIT}' }}\n")
}

#[tokio::test]
async fn role_installation_requires_a_maintainer_and_a_compatible_empty_project() {
    let api = SourceApi::start().await;
    api.call(Method::GET, "/source", Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    meta(&api, "Layer", COMPOSE_META).await;
    command(&api, "Layer", "setrole&role=layer", None)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    command(&api, "Layer", "setrole&role=layer", Some(BOB))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let before = api
        .call(Method::GET, "/source/Layer/_meta", Some(BOB), "")
        .await;
    before.assert_status(StatusCode::OK);
    assert!(!before.text().contains("<repository"));

    command(&api, "Layer", "setrole&role=layer", Some(ALICE))
        .await
        .assert_ok();
    let installed = api
        .call(Method::GET, "/source/Layer/_meta", Some(BOB), "")
        .await;
    installed.assert_status(StatusCode::OK);
    assert!(installed.text().contains(r#"<repository name="layer""#));
    assert!(!installed.text().contains("<arch>"));
    command(&api, "Layer", "setrole&role=layer", Some(ALICE))
        .await
        .assert_ok();
    assert_eq!(
        api.call(Method::GET, "/source/Layer/_meta", Some(BOB), "")
            .await
            .body,
        installed.body
    );
    command(&api, "Layer", "setrole&role=bitbake", Some(ADMIN))
        .await
        .assert_status(StatusCode::CONFLICT);
    command(&api, "Layer", "sync", Some(ALICE))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    meta(
        &api,
        "Layer",
        r#"<project><person userid="alice" role="maintainer"/><scmsync>https://example.test/layer.git</scmsync><repository name="layer"/></project>"#,
    ).await;
    command(&api, "Layer", "sync", Some(BOB))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    command(&api, "Layer", "sync", Some(ALICE))
        .await
        .assert_ok();

    meta(&api, "Occupied", "<project/>").await;
    api.call(
        Method::PUT,
        "/source/Occupied/recipe/_meta",
        Some(ADMIN),
        "<package/>",
    )
    .await
    .assert_ok();
    command(&api, "Occupied", "setrole&role=layer", Some(ADMIN))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let occupied = api
        .call(Method::GET, "/source/Occupied/_meta", Some(BOB), "")
        .await;
    occupied.assert_status(StatusCode::OK);
    assert!(!occupied.text().contains("<repository"));

    meta(
        &api,
        "OtherRepo",
        r#"<project><repository name="other"/></project>"#,
    )
    .await;
    meta(
        &api,
        "HasArch",
        r#"<project><repository name="layer"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    for project in ["OtherRepo", "HasArch"] {
        command(&api, project, "setrole&role=layer", Some(ADMIN))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    api.close().await;
}

#[derive(Deserialize)]
struct HistoryPage {
    #[serde(rename = "@next_before")]
    next_before: Option<i64>,
    #[serde(rename = "revision")]
    revisions: Vec<HistoryRevision>,
}

#[derive(Deserialize)]
struct HistoryRevision {
    #[serde(rename = "@rev")]
    rev: i64,
    #[serde(rename = "@sha256")]
    sha256: String,
    user: String,
    comment: Option<String>,
}

#[tokio::test]
async fn xml_config_preserves_original_yaml_and_pages_revision_metadata() {
    let api =
        SourceApi::start_with_body_limit(NonZeroUsize::new(1024 * 1024).expect("fixture limit"))
            .await;
    setup_composition(&api).await;
    command(&api, "Compose", "sync", Some(ALICE))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    command(&api, "Compose", "plan", Some(ALICE))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    api.call(Method::GET, CONFIG, None, "")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    api.call(Method::GET, HISTORY, None, "")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    api.call(Method::GET, CONFIG, Some(BOB), "")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    api.call(Method::PUT, CONFIG, None, BASE_YAML)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    api.call(Method::PUT, CONFIG, Some(BOB), BASE_YAML)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    api.call(Method::PUT, "/source/Tool/_yocto", Some(ADMIN), BASE_YAML)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    api.call(Method::PUT, CONFIG, Some(ALICE), " ".repeat(256 * 1024 + 1))
        .await
        .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
    api.call(
        Method::PUT,
        CONFIG,
        Some(ALICE),
        BASE_YAML.replace("Tool", "Compose"),
    )
    .await
    .assert_status(StatusCode::BAD_REQUEST);
    api.call(
        Method::PUT,
        &format!("{CONFIG}?comment=first"),
        Some(ALICE),
        BASE_YAML,
    )
    .await
    .assert_ok();
    let updated = format!("# keep café and comments\n{BASE_YAML}");
    api.call(Method::PUT, CONFIG, Some(ALICE), updated.clone())
        .await
        .assert_ok();
    let latest = api.call(Method::GET, CONFIG, Some(BOB), "").await;
    latest.assert_status(StatusCode::OK);
    assert_eq!(
        latest.headers[header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(latest.text(), updated);
    let first = api
        .call(Method::GET, &format!("{CONFIG}?rev=1"), Some(BOB), "")
        .await;
    first.assert_status(StatusCode::OK);
    assert_eq!(first.text(), BASE_YAML);
    let page = api
        .call(Method::GET, &format!("{HISTORY}?limit=1"), Some(BOB), "")
        .await;
    page.assert_status(StatusCode::OK);
    assert!(!page.text().contains("core-image-minimal"));
    let page: HistoryPage = xml::from_str(page.text()).expect("Yocto history XML");
    assert_eq!(page.next_before, Some(2));
    let [latest_revision] = page.revisions.as_slice() else {
        panic!("one history entry expected")
    };
    assert_eq!(latest_revision.rev, 2);
    assert_eq!(latest_revision.user, "alice");
    assert!(latest_revision.comment.is_none());
    let older = api
        .call(
            Method::GET,
            &format!("{HISTORY}?before=2&limit=1"),
            Some(BOB),
            "",
        )
        .await;
    older.assert_status(StatusCode::OK);
    let older: HistoryPage = xml::from_str(older.text()).expect("older Yocto history XML");
    assert_eq!(older.next_before, None);
    let [original] = older.revisions.as_slice() else {
        panic!("one older history entry expected")
    };
    assert_eq!(original.rev, 1);
    assert_eq!(original.comment.as_deref(), Some("first"));
    let original_tag = first.headers[header::ETAG].to_str().expect("revision ETag");
    assert!(original_tag.contains(&original.sha256));
    for uri in [
        format!("{HISTORY}?before=0"),
        format!("{HISTORY}?limit=501"),
    ] {
        api.call(Method::GET, &uri, Some(BOB), "")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    api.close().await;
}

#[tokio::test]
async fn composition_reference_checks_use_selected_yaml_and_current_paths_without_disclosure() {
    let api = SourceApi::start().await;
    setup_composition(&api).await;
    meta(&api, "SecretLayer", "<project/>").await;
    setrole(&api, "SecretLayer", "layer").await;
    let original = pinned("SecretLayer");
    api.call(Method::PUT, CONFIG, Some(ALICE), original.clone())
        .await
        .assert_ok();
    api.call(Method::GET, CONFIG, Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);

    meta(
        &api,
        "SecretLayer",
        r#"<project><access><disable/></access><repository name="layer"/></project>"#,
    )
    .await;
    let forbidden = api.call(Method::GET, CONFIG, Some(ALICE), "").await;
    forbidden.assert_status(StatusCode::FORBIDDEN);
    assert!(!forbidden.text().contains("SecretLayer"));
    let history = api.call(Method::GET, HISTORY, Some(ALICE), "").await;
    history.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(history.body, forbidden.body);
    let denied = api
        .call(Method::PUT, CONFIG, Some(ALICE), original.clone())
        .await;
    let missing = api
        .call(Method::PUT, CONFIG, Some(ALICE), pinned("MissingLayer"))
        .await;
    denied.assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(denied.body, missing.body);
    assert!(!denied.text().contains("SecretLayer"));
    api.call(Method::GET, CONFIG, Some(ADMIN), "")
        .await
        .assert_status(StatusCode::OK);

    api.call(Method::PUT, CONFIG, Some(ALICE), BASE_YAML)
        .await
        .assert_ok();
    api.call(Method::GET, CONFIG, Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    api.call(Method::GET, HISTORY, Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    let old = format!("{CONFIG}?rev=1");
    assert_eq!(
        api.call(Method::GET, &old, Some(ALICE), "").await.body,
        forbidden.body
    );
    api.call(Method::DELETE, "/source/SecretLayer", Some(ADMIN), "")
        .await
        .assert_ok();
    let restored_read = api.call(Method::GET, &old, Some(ALICE), "").await;
    restored_read.assert_status(StatusCode::OK);
    assert_eq!(restored_read.text(), original);

    meta(&api, "PathLayer", "<project/>").await;
    setrole(&api, "PathLayer", "layer").await;
    meta(
        &api,
        "Compose",
        r#"<project><person userid="alice" role="maintainer"/><repository name="standard"><path project="PathLayer" repository="layer"/></repository></project>"#,
    ).await;
    api.call(Method::GET, CONFIG, Some(ALICE), "")
        .await
        .assert_status(StatusCode::OK);
    meta(
        &api,
        "PathLayer",
        r#"<project><sourceaccess><disable/></sourceaccess><repository name="layer"/></project>"#,
    )
    .await;
    for uri in [CONFIG, HISTORY, &old] {
        let path_protected = api.call(Method::GET, uri, Some(ALICE), "").await;
        path_protected.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(path_protected.body, forbidden.body);
    }
    let denied_path = api.call(Method::PUT, CONFIG, Some(ALICE), BASE_YAML).await;
    denied_path.assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(denied_path.body, denied.body);
    meta(&api, "Compose", COMPOSE_META).await;
    meta(
        &api,
        "Tool",
        "<project><sourceaccess><disable/></sourceaccess></project>",
    )
    .await;
    let protected_tool = api.call(Method::GET, CONFIG, Some(ALICE), "").await;
    protected_tool.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(protected_tool.body, forbidden.body);
    api.close().await;
}
