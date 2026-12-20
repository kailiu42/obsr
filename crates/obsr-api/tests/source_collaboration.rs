#[path = "source_collaboration/special.rs"]
mod special;
#[path = "support/source.rs"]
pub mod support;

use axum::http::{Method, StatusCode, header};
use obsr_model::xml::{self, ApiStatus, status::StatusItem};
use roxmltree::Document;
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const ORIGIN: &str = "/source/home:alice:origin";
const SOURCE: &str = "/source/home:alice:origin/base";
const DEST: &str = "/source/home:bob:dest";
const REPO: &str =
    r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#;

async fn fixture() -> SourceApi {
    let api = SourceApi::start().await;
    for (user, path, body) in [
        (ALICE, format!("{ORIGIN}/_meta"), REPO),
        (ALICE, format!("{SOURCE}/_meta"), "<package/>"),
        (BOB, format!("{DEST}/_meta"), REPO),
    ] {
        api.call(Method::PUT, &path, Some(user), body)
            .await
            .assert_ok();
    }
    api
}

async fn get(api: &SourceApi, path: &str, user: &str) -> TestResponse {
    api.call(Method::GET, path, Some(user), "").await
}

async fn put(api: &SourceApi, path: &str, user: &str, body: &'static str) {
    api.call(Method::PUT, path, Some(user), body)
        .await
        .assert_status(StatusCode::OK);
}

async fn post(api: &SourceApi, path: &str, user: &str) -> TestResponse {
    api.call(Method::POST, path, Some(user), "").await
}

fn expect_revision(response: &TestResponse, expected: &str) {
    response.assert_backend_wire_xml(StatusCode::OK);
    let doc = Document::parse(response.text()).expect("revision XML");
    let root = doc.root_element();
    assert_eq!(root.tag_name().name(), "revision");
    assert_eq!(root.attribute("rev"), Some(expected));
}

#[tokio::test]
async fn copy_targets_url_package_pins_old_revision_and_expands_links() {
    let api = fixture().await;
    put(&api, &format!("{SOURCE}/note"), ALICE, "first\n").await;
    put(&api, &format!("{SOURCE}/note"), ALICE, "second\n").await;
    let copy = post(
        &api,
        &format!(
            "{DEST}/copy?cmd=copy&oproject=home:alice:origin&opackage=base&orev=1&comment=pin"
        ),
        BOB,
    )
    .await;
    expect_revision(&copy, "1");
    assert_eq!(
        get(&api, &format!("{DEST}/copy/note"), BOB).await.body,
        "first\n"
    );
    assert_eq!(
        get(&api, &format!("{SOURCE}/note"), BOB).await.body,
        "second\n"
    );
    post(&api, &format!("{SOURCE}?cmd=copy"), ALICE)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "missing_revision");
    let rollback = post(&api, &format!("{SOURCE}?cmd=copy&orev=1"), ALICE).await;
    expect_revision(&rollback, "3");

    put(&api, &format!("{ORIGIN}/linked/_meta"), ALICE, "<package/>").await;
    put(
        &api,
        &format!("{ORIGIN}/linked/_link"),
        ALICE,
        r#"<link package="base" rev="2"/>"#,
    )
    .await;
    put(
        &api,
        &format!("{ORIGIN}/linked/local"),
        ALICE,
        "link only\n",
    )
    .await;
    let linkdiff = post(
        &api,
        &format!("{ORIGIN}/linked?cmd=linkdiff&view=xml&file%5B%5D=local&file%5B%5D=local"),
        BOB,
    )
    .await;
    linkdiff.assert_backend_wire_xml(StatusCode::OK);
    assert_eq!(linkdiff.text().matches("name=\"local\"").count(), 1);
    assert!(linkdiff.text().contains("+link only\n"));
    post(&api, &format!("{ORIGIN}/linked?cmd=linkdiff&rev=0"), BOB)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let expanded = post(
        &api,
        &format!("{DEST}/flat?cmd=copy&oproject=home:alice:origin&opackage=linked&expand=1"),
        BOB,
    )
    .await;
    expect_revision(&expanded, "1");
    assert_eq!(
        get(&api, &format!("{DEST}/flat/note"), BOB).await.body,
        "second\n"
    );
    get(&api, &format!("{DEST}/flat/_link"), BOB)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    api.close().await;
}

#[tokio::test]
async fn branch_read_only_source_and_preserve_target_on_denial_or_conflict() {
    let api = fixture().await;
    put(&api, &format!("{SOURCE}/note"), ALICE, "original\n").await;
    post(
        &api,
        &format!(
            "{SOURCE}?cmd=branch&target_project=home:alice:origin&target_package=denied&force=1"
        ),
        BOB,
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    get(&api, &format!("{ORIGIN}/denied/_meta"), ALICE)
        .await
        .assert_status(StatusCode::NOT_FOUND);

    let command = format!("{SOURCE}?cmd=branch");
    let branch = post(&api, &command, BOB).await;
    branch.assert_api_wire_xml(StatusCode::OK);
    let receipt: ApiStatus = xml::from_str(branch.text()).expect("branch receipt");
    assert_eq!(receipt.code, "ok");
    let mut fields: Vec<_> = receipt
        .items
        .iter()
        .filter_map(|item| match item {
            StatusItem::Data(data) => Some((data.name.as_str(), data.value.as_str())),
            _ => None,
        })
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            ("package", "base"),
            ("project", "home:alice:origin"),
            ("sourcepackage", "base"),
            ("sourceproject", "home:alice:origin"),
            ("target_package", "base"),
            ("target_project", "home:bob:branches:home:alice:origin"),
            ("targetpackage", "base"),
            ("targetproject", "home:bob:branches:home:alice:origin"),
        ]
    );
    let project = "/source/home:bob:branches:home:alice:origin";
    let link = get(&api, &format!("{project}/base/_link"), BOB).await;
    let doc = Document::parse(link.text()).expect("branch link");
    assert!(doc.root_element().attribute("baserev").is_some());
    assert!(
        doc.root_element()
            .descendants()
            .any(|node| node.has_tag_name("branch"))
    );
    let meta = get(&api, &format!("{project}/_meta"), BOB).await;
    assert!(
        meta.text()
            .contains(r#"<path project="home:alice:origin" repository="standard""#)
    );

    let history = format!("{project}/base/_history");
    let before = get(&api, &history, BOB).await;
    post(&api, &command, BOB)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "double_branch_package");
    post(&api, &format!("{command}&missingok=1"), BOB)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "not_missing");
    let staged = format!("{project}/base/pending?rev=upload");
    put(&api, &staged, BOB, "pending\n").await;
    post(&api, &format!("{command}&force=1"), BOB)
        .await
        .assert_error(StatusCode::CONFLICT, "upload_pending");
    assert_eq!(get(&api, &staged, BOB).await.body, "pending\n");
    post(
        &api,
        &format!("{project}/base?cmd=lock&comment=freeze"),
        BOB,
    )
    .await
    .assert_ok();
    post(&api, &format!("{command}&force=1"), BOB)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert_eq!(get(&api, &history, BOB).await.body, before.body);
    api.close().await;
}

#[tokio::test]
async fn hidden_link_source_is_not_exposed_by_collaboration() {
    let api = fixture().await;
    put(
        &api,
        "/source/Restricted/_meta",
        ADMIN,
        "<project><access><disable/></access></project>",
    )
    .await;
    put(
        &api,
        "/source/Restricted/private/_meta",
        ADMIN,
        "<package/>",
    )
    .await;
    put(
        &api,
        "/source/Restricted/private/note",
        ADMIN,
        "private text\n",
    )
    .await;
    put(
        &api,
        &format!("{SOURCE}/_link"),
        ADMIN,
        r#"<link project="Restricted" package="private"/>"#,
    )
    .await;
    for path in [
        format!("{DEST}/blocked?cmd=copy&oproject=home:alice:origin&opackage=base&expand=1"),
        format!("{SOURCE}?cmd=linkdiff&view=xml"),
        format!("{SOURCE}?cmd=branch"),
        format!("{SOURCE}?cmd=diff&oproject=Restricted&opackage=private&orev=0&missingok=1"),
    ] {
        let response = post(&api, &path, BOB).await;
        response.assert_status(StatusCode::NOT_FOUND);
        assert!(
            !response.text().contains("Restricted"),
            "{path}: {}",
            response.text()
        );
        assert!(
            !response.text().contains("private text"),
            "{path}: {}",
            response.text()
        );
    }
    for path in [
        format!("{DEST}/blocked/_meta"),
        "/source/home:bob:branches:home:alice:origin/_meta".to_owned(),
    ] {
        get(&api, &path, BOB)
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    api.close().await;
}

#[tokio::test]
async fn branch_applies_default_access_only_to_new_projects() {
    let api = fixture().await;
    put(&api, &format!("{SOURCE}/note"), ALICE, "original\n").await;
    put(
        &api,
        "/configuration",
        ADMIN,
        "<configuration><default_access_disabled>on</default_access_disabled></configuration>",
    )
    .await;
    post(&api, &format!("{SOURCE}?cmd=branch"), BOB)
        .await
        .assert_api_wire_xml(StatusCode::OK);
    let home_branch = "/source/home:bob:branches:home:alice:origin/_meta";
    get(&api, home_branch, BOB)
        .await
        .assert_status(StatusCode::OK);
    get(&api, home_branch, ALICE)
        .await
        .assert_status(StatusCode::NOT_FOUND);

    post(
        &api,
        &format!("{SOURCE}?cmd=branch&target_project=home:bob:dest&target_package=public"),
        BOB,
    )
    .await
    .assert_api_wire_xml(StatusCode::OK);
    get(&api, &format!("{DEST}/public/_meta"), ALICE)
        .await
        .assert_status(StatusCode::OK);
    post(
        &api,
        &format!(
            "{SOURCE}?cmd=branch&target_project=home:bob:dest&target_package=private&noaccess=1"
        ),
        BOB,
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);
    get(&api, &format!("{DEST}/private/_meta"), BOB)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    api.close().await;
}

#[tokio::test]
async fn diff_uses_previous_revision_zero_upload_and_repeated_file_filters() {
    let api = fixture().await;
    put(&api, &format!("{SOURCE}/note"), ALICE, "alpha\n").await;
    put(&api, &format!("{SOURCE}/note"), ALICE, "beta <&>\n").await;
    put(&api, &format!("{SOURCE}/extra"), ALICE, "one\n").await;
    let diff = |query: &str| format!("{SOURCE}?cmd=diff&{query}");
    let plain = post(&api, &diff("orev=1&rev=2&unified=1&file=note"), BOB).await;
    plain.assert_status(StatusCode::OK);
    assert_eq!(plain.headers[header::CONTENT_TYPE], "text/plain");
    assert_eq!(
        plain.text(),
        "Index: note\n===================================================================\n\
         --- note (revision 1)\n+++ note (revision 2)\n@@ -1,1 +1,1 @@\n-alpha\n+beta <&>\n"
    );
    let implicit = post(&api, &diff("view=xml"), BOB).await;
    implicit.assert_backend_wire_xml(StatusCode::OK);
    assert_eq!(
        implicit.body,
        post(&api, &diff("view=xml&orev=2&rev=3"), BOB).await.body
    );
    assert!(implicit.text().contains("+one\n"));
    assert!(!implicit.text().contains("name=\"note\""));

    let empty = post(
        &api,
        &diff("view=xml&orev=0&file=note&file=extra&file=note&filelimit=0"),
        BOB,
    )
    .await;
    empty.assert_backend_wire_xml(StatusCode::OK);
    assert!(
        empty
            .text()
            .contains(r#"<old project="home:alice:origin" package="base" rev="0""#)
    );
    assert_eq!(empty.text().matches("name=\"note\"").count(), 1);
    assert!(empty.text().contains("name=\"extra\""));
    assert!(empty.text().contains("+beta &lt;&amp;&gt;\n</diff>"));

    let absent = post(
        &api,
        &diff("view=xml&oproject=Absent&opackage=base&orev=0&file=note"),
        BOB,
    )
    .await;
    absent.assert_backend_wire_xml(StatusCode::OK);
    assert!(
        absent
            .text()
            .contains(r#"<old project="Absent" package="base" rev="0""#)
    );

    put(
        &api,
        &format!("{SOURCE}/extra?rev=upload"),
        ALICE,
        "staged\n",
    )
    .await;
    let upload = post(&api, &diff("orev=3&view=xml"), BOB).await;
    upload.assert_backend_wire_xml(StatusCode::OK);
    assert!(upload.text().contains("+staged\n"));
    post(&api, &diff("view=xml&filelimit=-1"), BOB)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    for line in ["before\n", "after\n"] {
        api.call(
            Method::PUT,
            &format!("{SOURCE}/budget"),
            Some(ALICE),
            line.repeat(5_000),
        )
        .await
        .assert_status(StatusCode::OK);
    }
    post(
        &api,
        &diff("unified=1&file=budget&filelimit=0&tarlimit=0"),
        BOB,
    )
    .await
    .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
    api.close().await;
}

#[tokio::test]
async fn diff_filters_archive_members_and_issues_without_returning_other_files() {
    const ARCHIVE: &[u8] =
        include_bytes!("../../obsr-compat-qa/scenarios/p2-source/data/services/service-input.tar");
    let api = fixture().await;
    api.call(
        Method::PUT,
        &format!("{SOURCE}/fixture.tar"),
        Some(ALICE),
        ARCHIVE,
    )
    .await
    .assert_status(StatusCode::OK);
    put(
        &api,
        &format!("{SOURCE}/package.changes"),
        ALICE,
        "- Fix parser (bsc#12345)\n",
    )
    .await;
    let member = post(
        &api,
        &format!("{SOURCE}?cmd=diff&orev=0&view=xml&tarlimit=0&file=fixture.tar/payload.txt"),
        BOB,
    )
    .await;
    member.assert_backend_wire_xml(StatusCode::OK);
    assert!(member.text().contains("fixture.tar/payload.txt"));
    assert!(!member.text().contains("package.changes"));

    let issues = post(
        &api,
        &format!("{SOURCE}?cmd=diff&orev=1&view=xml&onlyissues=1"),
        BOB,
    )
    .await;
    issues.assert_backend_wire_xml(StatusCode::OK);
    assert!(issues.text().contains("<files/>"));
    assert!(issues.text().contains(r#"tracker="bsc" name="12345""#));

    put(
        &api,
        &format!("{SOURCE}/_meta"),
        ALICE,
        "<package><title>Metadata title</title></package>",
    )
    .await;
    let metadata = post(&api, &format!("{SOURCE}?cmd=diff&meta=1&view=xml"), BOB).await;
    metadata.assert_backend_wire_xml(StatusCode::OK);
    assert!(metadata.text().contains(r#"name="_meta""#));
    assert!(metadata.text().contains("Metadata title"));
    assert!(!metadata.text().contains("package.changes"));
    api.close().await;
}
