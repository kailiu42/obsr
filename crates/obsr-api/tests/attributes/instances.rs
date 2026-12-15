use obsr_model::xml::{
    Directory,
    attribute::{Attribute, Definition, Namespace},
    directory::DirectoryItem,
};

use super::{
    ADMIN, ALICE, BOB, Method, PACKAGE, PACKAGE_ATTRIBUTES, PACKAGE_META, PROJECT_ATTRIBUTES,
    SourceApi, StatusCode, current, define, get, history, identify, parse_attributes, rejected,
    setup_catalog, snapshot, sources, write, xml,
};

// The recorded scenario also exercises search, which is outside this API contract.
macro_rules! fixture {
    ($file:literal) => {
        include_str!(concat!(
            "../../../obsr-compat-qa/scenarios/p2-source/data/search-attributes/",
            $file
        ))
    };
}

macro_rules! recorded {
    ($file:literal) => {
        include_str!(concat!(
            "../../../obsr-compat-qa/recordings/upstream/p2-source/search-attributes/",
            $file,
            ".body.xml"
        ))
    };
}

async fn assert_recorded(api: &SourceApi, path: &str, body: &str) {
    assert_eq!(current(api, path).await, parse_attributes(body), "{path}");
}

#[tokio::test]
async fn upstream_attribute_workflow_preserves_wire_order_defaulting_and_scope() {
    const PROJECT: &str = "/source/home:alice:q0-search-attributes";
    const PKG: &str = "/source/home:alice:q0-search-attributes/attrib-probe";
    const ATTRIBUTES: &str = "/source/home:alice:q0-search-attributes/attrib-probe/_attribute";
    const ORDERED: &str =
        "/source/home:alice:q0-search-attributes/attrib-probe/_attribute/Q0SourceSearch:Ordered";
    const BINARY: &str = "/source/home:alice:q0-search-attributes/attrib-probe/q0-bin/_attribute/Q0SourceSearch:Ordered";
    const SINGLE: &str =
        "/source/home:alice:q0-search-attributes/attrib-probe/_attribute/Q0SourceSearch:Single";
    const NS: &str = "/attribute/Q0SourceSearch/_meta";
    const TYPE: &str = "/attribute/Q0SourceSearch/Ordered/_meta";
    const EMPTY: &str =
        r#"<attributes><attribute namespace="Q0SourceSearch" name="Ordered"/></attributes>"#;
    let api = SourceApi::start().await;
    identify(&api).await;
    for (path, body) in [
        (format!("{PROJECT}/_meta"), fixture!("project.xml")),
        (format!("{PKG}/_meta"), fixture!("package.xml")),
    ] {
        write(&api, Method::PUT, &path, ALICE, body).await;
    }
    write(
        &api,
        Method::PUT,
        NS,
        ADMIN,
        r#"<namespace name="Q0SourceSearch"><modifiable_by user="alice"/></namespace>"#,
    )
    .await;
    let response = get(&api, NS).await;
    response.assert_api_xml(StatusCode::OK, "attribute_namespace_meta.xsd");
    assert_eq!(
        xml::from_str_strict::<Namespace>(response.text()).expect("namespace"),
        xml::from_str_strict(recorded!("002-read-namespace")).expect("recorded namespace")
    );
    write(
        &api,
        Method::PUT,
        TYPE,
        ALICE,
        fixture!("ordered-definition.xml"),
    )
    .await;
    write(
        &api,
        Method::POST,
        "/attribute/Q0SourceSearch/Single/_meta",
        ALICE,
        r#"<definition namespace="Q0SourceSearch" name="Single"><count>1</count></definition>"#,
    )
    .await;
    let listing = get(&api, "/attribute/Q0SourceSearch").await;
    listing.assert_api_xml(StatusCode::OK, "directory.xsd");
    let listing: Directory = xml::from_str_strict(listing.text()).expect("namespace listing");
    let recorded: Directory = xml::from_str_strict(recorded!("005-list-namespace-definitions"))
        .expect("recorded listing");
    assert_eq!(listing.count, recorded.count);
    assert_eq!(listing.items.len(), recorded.items.len());
    assert!(
        recorded
            .items
            .iter()
            .all(|item| listing.items.contains(item))
    );

    let response = get(&api, TYPE).await;
    response.assert_api_xml(StatusCode::OK, "attrib_type.rng");
    assert_eq!(
        xml::from_str_strict::<Definition>(response.text()).expect("definition"),
        xml::from_str_strict(recorded!("006-read-ordered-definition"))
            .expect("recorded definition")
    );

    write(
        &api,
        Method::POST,
        &format!("{PROJECT}/_attribute"),
        ALICE,
        r#"<attributes><attribute namespace="Q0SourceSearch" name="Ordered"><value>project-z</value><value>project-a</value></attribute></attributes>"#,
    )
    .await;
    assert_recorded(
        &api,
        &format!("{PROJECT}/_attribute/Q0SourceSearch:Ordered"),
        recorded!("008-read-project-value-order"),
    )
    .await;
    let with_default = format!("{ORDERED}?with_default=1");
    assert_recorded(
        &api,
        &with_default,
        recorded!("011-with-default-does-not-create-missing-instance"),
    )
    .await;
    write(&api, Method::POST, ORDERED, ALICE, EMPTY).await;
    let empty_revision = history(&api, PKG).await;
    assert_recorded(&api, ORDERED, recorded!("013-read-empty-instance")).await;
    assert_recorded(
        &api,
        &with_default,
        recorded!("014-with-default-fills-existing-empty-instance"),
    )
    .await;
    assert_recorded(&api, ORDERED, recorded!("013-read-empty-instance")).await;
    assert_eq!(history(&api, PKG).await, empty_revision);

    write(
        &api,
        Method::POST,
        ATTRIBUTES,
        ALICE,
        fixture!("package-attributes.xml"),
    )
    .await;
    assert_recorded(
        &api,
        &format!("{ORDERED}?with_project=1&with_default=1"),
        recorded!("016-with-project-appends-instead-of-overriding"),
    )
    .await;
    // osc meta --add reads the explicit instance, extends its values, and POSTs the replacement.
    let mut edit = current(&api, ORDERED).await;
    let [item] = edit.attributes.as_mut_slice() else {
        panic!("expected only the named instance: {edit:?}");
    };
    item.values.push("appended".to_owned());
    write(
        &api,
        Method::POST,
        ORDERED,
        ALICE,
        xml::to_string(&edit).expect("osc-style attribute edit"),
    )
    .await;
    let before = history(&api, PKG).await;
    api.call(
        Method::POST,
        ORDERED,
        Some(ALICE),
        r#"<attributes><attribute namespace="Q0SourceSearch" name="Ordered"><value>not-allowed</value></attribute></attributes>"#,
    )
    .await
    .assert_error(
        StatusCode::BAD_REQUEST,
        "Value 'not-allowed' is not allowed. Please use one of: default-z, default-a, project-z, project-a, package-z, package-a, appended, binary-z, binary-a",
    );
    api.call(
        Method::POST,
        ATTRIBUTES,
        Some(ALICE),
        fixture!("rejected-batch.xml"),
    )
    .await
    .assert_error(
        StatusCode::BAD_REQUEST,
        "has 2 values, but only 1 are allowed",
    );
    api.call(
        Method::POST,
        SINGLE,
        Some(ALICE),
        r#"<attributes><attribute namespace="Q0SourceSearch" name="Single"/></attributes>"#,
    )
    .await
    .assert_error(
        StatusCode::BAD_REQUEST,
        "has 0 values, but only 1 are allowed",
    );
    api.call(Method::POST, ORDERED, Some(BOB), EMPTY)
        .await
        .assert_error_summary(
            StatusCode::FORBIDDEN,
            "create_attrib_not_authorized",
            "Sorry, you are not authorized to create this attrib.",
        );
    api.call(Method::DELETE, ORDERED, Some(BOB), "")
        .await
        .assert_error_summary(
            StatusCode::FORBIDDEN,
            "change_attribute_no_permission",
            "User bob has no permission to change attribute",
        );
    assert_recorded(
        &api,
        ORDERED,
        recorded!("023-rejected-writes-preserve-ordered-values"),
    )
    .await;
    assert_recorded(
        &api,
        SINGLE,
        recorded!("024-rejected-batch-preserves-fixed-count-value"),
    )
    .await;
    assert_eq!(history(&api, PKG).await, before);

    write(
        &api,
        Method::POST,
        BINARY,
        ALICE,
        r#"<attributes><attribute namespace="Q0SourceSearch" name="Ordered"><value>binary-z</value><value>binary-a</value></attribute></attributes>"#,
    )
    .await;
    let binary = recorded!("026-read-binary-value-order");
    assert_recorded(&api, BINARY, binary).await;
    let all = current(&api, ORDERED).await;
    assert_eq!(all.attributes.len(), 2, "{all:?}");
    assert!(
        all.attributes
            .contains(&parse_attributes(binary).attributes[0]),
        "{all:?}"
    );
    assert!(all.attributes.contains(&edit.attributes[0]), "{all:?}");
    assert_recorded(&api, &format!("{BINARY}?with_project=1"), binary).await;
    assert_recorded(
        &api,
        &format!("{PKG}/q0-other-bin/_attribute/Q0SourceSearch:Ordered?with_default=1"),
        recorded!("027-other-binary-has-no-instance"),
    )
    .await;
    write(&api, Method::DELETE, BINARY, ALICE, "").await;
    assert_recorded(
        &api,
        ORDERED,
        recorded!("029-binary-deletion-removes-only-binary-instance"),
    )
    .await;
    let before = history(&api, PKG).await;
    rejected(
        &api.call(Method::DELETE, BINARY, Some(ALICE), "").await,
        StatusCode::NOT_FOUND,
    );
    assert_eq!(history(&api, PKG).await, before);

    write(
        &api,
        Method::DELETE,
        "/attribute/Q0SourceSearch/Single",
        ALICE,
        "",
    )
    .await;
    get(&api, "/attribute/Q0SourceSearch/Single/_meta")
        .await
        .assert_error(StatusCode::NOT_FOUND, "unknown_attribute");
    assert_eq!(current(&api, ATTRIBUTES).await, edit);
    let after_type_removal = history(&api, PKG).await;
    assert_eq!(
        after_type_removal.revisions.len(),
        before.revisions.len() + 1
    );
    let before_type_removal = before.revisions.last().expect("attribute revision");
    let archived = snapshot(
        &api,
        &format!("{ATTRIBUTES}?rev={}", before_type_removal.rev.get()),
    )
    .await;
    assert!(
        archived
            .attributes
            .iter()
            .any(|attribute| attribute.name == "Single")
    );
    write(&api, Method::DELETE, "/attribute/Q0SourceSearch", ADMIN, "").await;
    assert!(current(&api, ATTRIBUTES).await.attributes.is_empty());
    assert_eq!(
        history(&api, PKG).await.revisions.len(),
        after_type_removal.revisions.len() + 1
    );
    assert!(
        current(&api, &format!("{PROJECT}/_attribute"))
            .await
            .attributes
            .is_empty()
    );
    api.close().await;
}

#[tokio::test]
async fn instance_validation_rejects_the_entire_request_and_preserves_history() {
    let api = SourceApi::start().await;
    sources(&api, "<package/>").await;
    setup_catalog(&api).await;
    define(&api, "Text", "<default><value>fallback</value></default>").await;
    define(&api, "Flag", "<count>0</count>").await;
    define(&api, "Issues", "<issue_list/>").await;
    let original = r#"<attributes><attribute namespace="Catalog" name="Text"><value/></attribute><attribute namespace="Catalog" name="Flag"/></attributes>"#;
    write(&api, Method::POST, PACKAGE_ATTRIBUTES, ALICE, original).await;
    let before = history(&api, PACKAGE).await;
    for (path, body) in [
        (PACKAGE_ATTRIBUTES, "<attributes/>"),
        (
            PACKAGE_ATTRIBUTES,
            r#"<package><attribute namespace="Catalog" name="Flag"/></package>"#,
        ),
        (
            PACKAGE_ATTRIBUTES,
            r#"<attributes><attribute namespace="Catalog" name="Text"><value>replace</value></attribute><attribute namespace="Catalog" name="Flag"><value/></attribute></attributes>"#,
        ),
        (
            PACKAGE_ATTRIBUTES,
            r#"<attributes><attribute namespace="Catalog" name="Text"/><attribute namespace="Catalog" name="Text"/></attributes>"#,
        ),
        (
            PACKAGE_ATTRIBUTES,
            r#"<attributes><attribute namespace="Catalog" name="Text"><issue name="1" tracker="bsc"/></attribute></attributes>"#,
        ),
        (
            PACKAGE_ATTRIBUTES,
            r#"<attributes><attribute namespace="Catalog" name="Issues"><issue name="" tracker="bsc"/></attribute></attributes>"#,
        ),
        (
            "/source/home:alice:attrs/pkg/_attribute/Catalog:Text",
            r#"<attributes><attribute namespace="Catalog" name="Flag"/></attributes>"#,
        ),
        ("/source/home:alice:attrs/pkg/_attribute/Catalog", original),
        (
            "/source/home:alice:attrs/pkg/_attribute/Catalog:Text:Extra",
            original,
        ),
        ("/source/home:alice:attrs/pkg/_attribute/Catalog:", original),
        (
            "/source/home:alice:attrs/pkg/real/_attribute/Catalog:Text",
            r#"<attributes><attribute namespace="Catalog" name="Text" binary="other"/></attributes>"#,
        ),
        (
            "/source/home:alice:attrs/pkg/real/_attribute",
            r#"<attributes><attribute namespace="Catalog" name="Text"/><attribute namespace="Catalog" name="Text" binary="real"/></attributes>"#,
        ),
        (
            PROJECT_ATTRIBUTES,
            r#"<attributes><attribute namespace="Catalog" name="Text" binary="other"/></attributes>"#,
        ),
        (
            "/source/home:alice:attrs/_project/bin/_attribute",
            r#"<attributes><attribute namespace="Catalog" name="Text"/></attributes>"#,
        ),
    ] {
        rejected(
            &api.call(Method::POST, path, Some(ALICE), body).await,
            StatusCode::BAD_REQUEST,
        );
    }
    api.call(
        Method::POST,
        PACKAGE_ATTRIBUTES,
        Some(ALICE),
        r#"<attributes><attribute namespace="Catalog" name="Text"><value>replace</value></attribute><attribute namespace="Catalog" name="Missing"/></attributes>"#,
    )
    .await
    .assert_error(StatusCode::NOT_FOUND, "unknown_attribute_type");
    let attrs = current(&api, &format!("{PACKAGE_ATTRIBUTES}?with_default=1")).await;
    assert_eq!(attrs.attributes.len(), 2, "{attrs:?}");
    let text = attrs
        .attributes
        .iter()
        .find(|item| item.name == "Text")
        .expect("Text");
    assert_eq!(text.values, [""]);
    let flag = attrs
        .attributes
        .iter()
        .find(|item| item.name == "Flag")
        .expect("Flag");
    assert!(flag.values.is_empty(), "{flag:?}");
    assert_eq!(history(&api, PACKAGE).await, before);
    assert!(
        current(&api, PROJECT_ATTRIBUTES)
            .await
            .attributes
            .is_empty()
    );
    api.call(Method::PUT, PACKAGE_ATTRIBUTES, Some(ALICE), original)
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unsupported");
    api.call(Method::DELETE, PACKAGE_ATTRIBUTES, Some(ALICE), "")
        .await
        .assert_status(StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(history(&api, PACKAGE).await, before);

    // Send values before issues, but read the upstream order: issues first, values second.
    let issues = r#"<attributes><attribute namespace="Catalog" name="Issues" binary="real"><value>z</value><value>a</value><issue name="20" tracker="bsc"/><issue name="10" tracker="boo"/></attribute></attributes>"#;
    write(&api, Method::POST, PACKAGE_ATTRIBUTES, ALICE, issues).await;
    assert_eq!(
        current(
            &api,
            "/source/home:alice:attrs/pkg/real/_attribute/Catalog:Issues"
        )
        .await,
        parse_attributes(issues)
    );
    assert_eq!(
        current(&api, &format!("{PACKAGE_ATTRIBUTES}?binary=real")).await,
        parse_attributes(issues)
    );
    assert!(
        current(&api, "/source/home:alice:attrs/pkg/other/_attribute")
            .await
            .attributes
            .is_empty()
    );
    api.close().await;
}

#[tokio::test]
async fn binary_query_selects_the_same_instance_for_reads_replacements_and_deletes() {
    const NAMED: &str = "/source/home:alice:attrs/pkg/_attribute/Catalog:Text";
    const TOOL: &str = "/source/home:alice:attrs/pkg/tool/_attribute/Catalog:Text";
    const PACKAGE_VALUE: &str = r#"<attributes><attribute namespace="Catalog" name="Text"><value>package</value></attribute></attributes>"#;
    const UPDATE: &str = r#"<attributes><attribute namespace="Catalog" name="Text"><value>updated</value></attribute></attributes>"#;
    const OTHER: &str =
        r#"<attributes><attribute namespace="Catalog" name="Text" binary="other"/></attributes>"#;
    let api = SourceApi::start().await;
    sources(&api, "<package/>").await;
    setup_catalog(&api).await;
    define(&api, "Text", "").await;
    write(&api, Method::POST, NAMED, ALICE, PACKAGE_VALUE).await;
    write(&api, Method::POST, TOOL, ALICE, PACKAGE_VALUE).await;
    let query = format!("{NAMED}?binary=to%6Fl");
    write(&api, Method::POST, &query, ALICE, UPDATE).await;
    let tool = current(&api, &query).await;
    let [item] = tool.attributes.as_slice() else {
        panic!("expected only tool: {tool:?}")
    };
    assert_eq!(item.binary.as_deref(), Some("tool"));
    assert_eq!(item.values, ["updated"]);
    assert_eq!(current(&api, &format!("{TOOL}?binary=tool")).await, tool);
    let before = history(&api, PACKAGE).await;
    let all = current(&api, NAMED).await;
    for path in [
        format!("{TOOL}?binary=other"),
        format!("{NAMED}?binary=tool&binary=other"),
        format!("{NAMED}?binary="),
        format!("{NAMED}?binary=a%2Fb"),
        format!("{PROJECT_ATTRIBUTES}/Catalog:Text?binary=tool"),
    ] {
        for (method, body) in [
            (Method::GET, ""),
            (Method::POST, UPDATE),
            (Method::DELETE, ""),
        ] {
            rejected(
                &api.call(method, &path, Some(ALICE), body).await,
                StatusCode::BAD_REQUEST,
            );
        }
    }
    rejected(
        &api.call(Method::POST, &query, Some(ALICE), OTHER).await,
        StatusCode::BAD_REQUEST,
    );
    assert_eq!(history(&api, PACKAGE).await, before);
    assert_eq!(current(&api, NAMED).await, all);
    write(&api, Method::DELETE, &query, ALICE, "").await;
    assert!(current(&api, TOOL).await.attributes.is_empty());
    assert_eq!(current(&api, NAMED).await, parse_attributes(PACKAGE_VALUE));
    api.close().await;
}

#[tokio::test]
async fn attribute_history_shares_meta_revisions_without_using_current_values() {
    const PROJECT_ALIAS: &str = "/source/home:alice:attrs/_project";
    const PROJECT_NAMED: &str = "/source/home:alice:attrs/_project/_attribute/Catalog:Text";
    const NAMED: &str = "/source/home:alice:attrs/pkg/_attribute/Catalog:Text";
    const PROJECT_TEXT: &str = r#"<attributes><attribute namespace="Catalog" name="Text"><value>project</value></attribute></attributes>"#;
    const EMPTY_TEXT: &str =
        r#"<attributes><attribute namespace="Catalog" name="Text"/></attributes>"#;
    const BATCH: &str = r#"<attributes><attribute namespace="Catalog" name="Text"/><attribute namespace="Catalog" name="Flag" binary="binary"><value>old</value></attribute></attributes>"#;
    let api = SourceApi::start().await;
    sources(&api, "<package/>").await;
    setup_catalog(&api).await;
    define(
        &api,
        "Text",
        "<default><value>currently-defaulted</value></default>",
    )
    .await;
    define(&api, "Flag", "").await;
    write(&api, Method::POST, PROJECT_NAMED, ALICE, PROJECT_TEXT).await;
    assert_eq!(
        current(&api, PROJECT_ATTRIBUTES).await,
        parse_attributes(PROJECT_TEXT)
    );
    assert_eq!(
        current(&api, PROJECT_NAMED).await,
        parse_attributes(PROJECT_TEXT)
    );
    assert_eq!(history(&api, PROJECT_ALIAS).await.revisions.len(), 2);
    let listing = get(&api, "/source/home:alice:attrs").await;
    let listing: Directory = xml::from_str(listing.text()).expect("project contents");
    assert!(
        matches!(listing.items.as_slice(), [DirectoryItem::Entry(entry)] if entry.name.as_deref() == Some("pkg")),
        "writing through _project must not create a package: {listing:?}"
    );
    write(&api, Method::POST, PACKAGE_ATTRIBUTES, ALICE, BATCH).await;
    let first = history(&api, PACKAGE).await;
    let [meta, attributes] = first.revisions.as_slice() else {
        panic!("meta plus one batch must create two revisions: {first:?}");
    };
    assert_eq!((meta.rev.get(), attributes.rev.get()), (1, 2));
    assert_eq!(attributes.user.as_str(), "alice");
    write(
        &api,
        Method::PUT,
        PACKAGE_META,
        ALICE,
        "<package><title>new title</title></package>",
    )
    .await;
    let current_before_delete =
        current(&api, &format!("{NAMED}?with_default=1&with_project=1")).await;
    let [package, project] = current_before_delete.attributes.as_slice() else {
        panic!("expected explicit package and appended project: {current_before_delete:?}");
    };
    assert_eq!(package.values, ["currently-defaulted"]);
    assert_eq!(project.values, ["project"]);
    let old = parse_attributes(BATCH);
    for path in [
        format!(
            "{PACKAGE_ATTRIBUTES}?rev={}&with_default=1&with_project=1",
            attributes.rev.get()
        ),
        format!("{NAMED}?rev={}", attributes.srcmd5.as_str()),
        format!("{PACKAGE_ATTRIBUTES}?meta=1"),
        format!("{PACKAGE_ATTRIBUTES}?view=xml"),
    ] {
        assert_eq!(snapshot(&api, &path).await, old, "{path}");
    }
    assert_eq!(
        snapshot(&api, &format!("{PROJECT_NAMED}?rev=2")).await,
        parse_attributes(PROJECT_TEXT)
    );
    for rev in ["1", "999", "11111111111111111111111111111111"] {
        get(&api, &format!("{NAMED}?rev={rev}"))
            .await
            .assert_status(StatusCode::NOT_FOUND);
    }
    assert_eq!(current(&api, NAMED).await, parse_attributes(EMPTY_TEXT));
    write(&api, Method::DELETE, NAMED, ALICE, "").await;
    let after = history(&api, PACKAGE).await;
    assert_eq!(after.revisions.len(), 4, "{after:?}");
    assert_eq!(
        snapshot(&api, &format!("{PACKAGE_ATTRIBUTES}?rev=3")).await,
        old
    );
    let remaining = current(&api, PACKAGE_ATTRIBUTES).await;
    assert!(
        matches!(remaining.attributes.as_slice(), [Attribute { binary: Some(binary), .. }] if binary == "binary"),
        "{remaining:?}"
    );
    assert_eq!(
        snapshot(&api, &format!("{PACKAGE_ATTRIBUTES}?rev=4")).await,
        remaining
    );
    assert!(current(&api, NAMED).await.attributes.is_empty());
    api.close().await;
}
