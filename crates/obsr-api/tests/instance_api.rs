#[path = "support/source.rs"]
pub mod support;

use axum::http::{Method, StatusCode};
use obsr_model::xml::{
    self, About, Architecture, Configuration, Directory,
    configuration::{OnOff, Registration, Setting},
    directory::DirectoryItem,
};

use support::{ADMIN, ALICE, BOB, SourceApi};

#[tokio::test]
async fn instance_xml_and_authentication_contract() {
    let api = SourceApi::start().await;

    let response = api.call(Method::GET, "/about", None, "").await;
    response.assert_api_xml(StatusCode::OK, "about.xsd");
    let about: About = xml::from_str(response.text()).expect("decode /about");
    assert_eq!(about.title, "Open Build Service API");
    assert_eq!(about.description, "API to the Open Build Service");
    assert_eq!(about.revision, "2.10.50");
    assert_eq!(
        about.commit.as_deref(),
        Some(concat!("obsr-", env!("CARGO_PKG_VERSION"))),
    );
    let head = api.call(Method::HEAD, "/about", None, "").await;
    head.assert_status(StatusCode::OK);
    assert!(head.body.is_empty());

    for path in ["/architectures", "/architectures/local", "/configuration"] {
        api.call(Method::GET, path, None, "")
            .await
            .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    }
    api.call(Method::PUT, "/configuration", None, "")
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");

    let response = api
        .call(Method::GET, "/architectures", Some(ALICE), "")
        .await;
    response.assert_api_xml(StatusCode::OK, "directory.xsd");
    let directory: Directory = xml::from_str(response.text()).expect("decode architecture list");
    let names: Vec<_> = directory
        .items
        .iter()
        .filter_map(|item| match item {
            DirectoryItem::Entry(entry) => entry.name.as_deref(),
            _ => None,
        })
        .collect();
    assert_eq!(
        directory.count,
        Some(u32::try_from(names.len()).expect("architecture count fits wire type")),
    );
    assert!(names.contains(&"local") && names.contains(&"x86_64"));

    let response = api
        .call(Method::GET, "/architectures/local", Some(BOB), "")
        .await;
    response.assert_api_xml(StatusCode::OK, "architecture.rng");
    let arch: Architecture = xml::from_str(response.text()).expect("decode architecture");
    assert_eq!(arch.name.as_str(), "local");
    api.call(Method::GET, "/architectures/LOCAL", Some(BOB), "")
        .await
        .assert_error(StatusCode::BAD_REQUEST, "unknown_architecture");
    api.close().await;
}

#[tokio::test]
async fn configuration_updates_schedulers_and_immediately_changes_authorization() {
    let api = SourceApi::start().await;

    // Prime the settings cache through a route that honors the anonymous switch.
    api.call(Method::GET, "/public", None, "")
        .await
        .assert_error(StatusCode::NOT_FOUND, "not_found");

    let original = api
        .call(Method::GET, "/configuration", Some(ALICE), "")
        .await;
    original.assert_api_xml(StatusCode::OK, "configuration.rng");
    let original: Configuration =
        xml::from_str(original.text()).expect("decode seeded configuration");
    assert!(
        original
            .settings
            .contains(&Setting::EnforceProjectKeys(OnOff::Off)),
        "the seeded configuration must leave project key enforcement off",
    );
    let desired = "<configuration>\
        <title>API configuration &amp; schedulers</title>\
        <anonymous>off</anonymous>\
        <change_password>on</change_password>\
        <registration>allow</registration>\
        <cleanup_after_days>30</cleanup_after_days>\
        <schedulers><arch>riscv64</arch></schedulers>\
        </configuration>";

    api.call(Method::PUT, "/configuration", Some(BOB), desired)
        .await
        .assert_error(StatusCode::FORBIDDEN, "admin_required");
    let response = api
        .call(Method::PUT, "/configuration", Some(ADMIN), desired)
        .await;
    response.assert_status(StatusCode::OK);
    assert!(response.body.is_empty());

    api.call(Method::GET, "/public", None, "")
        .await
        .assert_error(StatusCode::UNAUTHORIZED, "authentication_required");
    let response = api.call(Method::GET, "/configuration", Some(BOB), "").await;
    response.assert_api_xml(StatusCode::OK, "configuration.rng");
    let current: Configuration =
        xml::from_str(response.text()).expect("decode updated configuration");
    assert!(
        current
            .settings
            .contains(&Setting::Title("API configuration & schedulers".into()))
    );
    assert!(
        current
            .settings
            .contains(&Setting::CleanupAfterDays("30".into()))
    );
    assert!(current.settings.contains(&Setting::Anonymous(OnOff::Off)));
    assert!(
        current
            .settings
            .contains(&Setting::ChangePassword(OnOff::Off))
    );
    assert!(
        current
            .settings
            .contains(&Setting::Registration(Registration::Deny))
    );
    assert_eq!(
        current
            .settings
            .iter()
            .find(|setting| matches!(setting, Setting::Description(_))),
        original
            .settings
            .iter()
            .find(|setting| matches!(setting, Setting::Description(_))),
        "unset fields must not be cleared by a partial update",
    );
    assert!(
        current.settings.iter().any(|setting| matches!(
            setting,
            Setting::Schedulers(schedulers)
                if matches!(&schedulers.arches[..], [arch] if arch.as_str() == "riscv64")
        )),
        "scheduler PUT must enable the selected architecture and disable unselected ones",
    );
    api.call(Method::GET, "/architectures/x86_64", Some(BOB), "")
        .await
        .assert_api_xml(StatusCode::OK, "architecture.rng");

    for (body, code) in [
        ("<not-configuration/>", "validation_failed"),
        (
            "<configuration><title>Rejected</title><schedulers>\
             <arch>i586</arch><arch>not_in_catalog</arch>\
             </schedulers></configuration>",
            "unknown_architecture",
        ),
    ] {
        api.call(Method::PUT, "/configuration", Some(ADMIN), body)
            .await
            .assert_error(StatusCode::BAD_REQUEST, code);
    }
    let after_rejection = api
        .call(Method::GET, "/configuration", Some(ALICE), "")
        .await;
    after_rejection.assert_api_xml(StatusCode::OK, "configuration.rng");
    assert_eq!(
        xml::from_str::<Configuration>(after_rejection.text())
            .expect("decode unchanged configuration"),
        current,
        "rejected scheduler changes must not partially update the configuration",
    );
    api.close().await;
}
