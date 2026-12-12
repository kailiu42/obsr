#[path = "support/source.rs"]
pub mod support;

use std::{
    convert::Infallible,
    iter,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use futures_util::stream;
use obsr_db::auth::users::{PgUsers, User, UserRepository};
use obsr_model::xml::{self, ApiStatus, Person, status::StatusItem};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};

const DISPOSABLE: &str = "compat-disposable";
const DISPOSABLE_PATH: &str = "/person/compat-disposable";
const ACCOUNT_SUMMARY: &str = "Manage accounts through your identity provider (IdP).";

async fn put_person(
    api: &SourceApi,
    path: &str,
    token: &str,
    body: impl Into<Body>,
) -> TestResponse {
    let request = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::ACCEPT, "application/xml")
        .header(header::CONTENT_TYPE, "application/xml")
        .body(body.into())
        .expect("build person PUT request");
    api.send(request).await
}

async fn stored_user(api: &SourceApi, login: &str) -> Option<User> {
    let mut conn = api.db().pool().acquire().await.expect("open DB connection");
    PgUsers
        .get_by_login(&mut conn, &login.parse().expect("valid fixture login"))
        .await
        .expect("query stored user")
}

fn assert_person_error(response: &TestResponse, status: StatusCode, code: &str, summary: &str) {
    response.assert_error(status, code);
    let document: ApiStatus = xml::from_str(response.text()).expect("decode status XML");
    assert!(
        matches!(document.items.as_slice(), [StatusItem::Summary(text)] if text == summary),
        "expected summary {summary:?} in {}",
        response.text()
    );
}

#[tokio::test]
async fn missing_person_puts_do_not_create_local_accounts() {
    let api = SourceApi::start().await;
    assert!(stored_user(&api, DISPOSABLE).await.is_none());

    for realname in ["Fixture", "Updated Fixture"] {
        let body = format!(
            "<person><login>compat-disposable</login>\
             <email>compat-disposable@example.test</email>\
             <realname>{realname}</realname><state>confirmed</state></person>"
        );
        let response = put_person(&api, DISPOSABLE_PATH, ADMIN, body).await;
        assert_person_error(
            &response,
            StatusCode::FORBIDDEN,
            "unsupported",
            ACCOUNT_SUMMARY,
        );
        assert!(
            stored_user(&api, DISPOSABLE).await.is_none(),
            "admin PUT created {DISPOSABLE} with realname {realname:?}"
        );
    }

    let consumed = Arc::new(AtomicBool::new(false));
    let body = Body::from_stream(stream::iter(iter::once_with({
        let consumed = Arc::clone(&consumed);
        move || {
            consumed.store(true, Ordering::Relaxed);
            Ok::<_, Infallible>("<person><login>")
        }
    })));
    let response = put_person(&api, DISPOSABLE_PATH, ADMIN, body).await;
    assert_person_error(
        &response,
        StatusCode::FORBIDDEN,
        "unsupported",
        ACCOUNT_SUMMARY,
    );
    assert!(
        !consumed.load(Ordering::Relaxed),
        "admin PUT for a missing account read the malformed XML body"
    );
    assert!(stored_user(&api, DISPOSABLE).await.is_none());

    let response = put_person(&api, DISPOSABLE_PATH, BOB, "<person/>").await;
    assert_person_error(&response, StatusCode::NOT_FOUND, "not_found", "Not found");
    assert!(stored_user(&api, DISPOSABLE).await.is_none());
    api.close().await;
}

#[tokio::test]
async fn admin_cannot_change_an_existing_users_realname() {
    let api = SourceApi::start().await;
    let path = "/person/alice";
    let response = api.call(Method::GET, path, Some(ALICE), "").await;
    response.assert_status(StatusCode::OK);
    let mut profile: Person = xml::from_str(response.text()).expect("decode Alice's profile");
    let before = stored_user(&api, "alice")
        .await
        .expect("Alice was provisioned");

    profile.realname = Some("Changed by admin".into());
    let body = xml::to_string(&profile).expect("encode Alice's profile update");
    let response = put_person(&api, path, ADMIN, body).await;
    assert_person_error(
        &response,
        StatusCode::FORBIDDEN,
        "unsupported",
        "Manage your profile through your identity provider (IdP).",
    );

    let after = stored_user(&api, "alice")
        .await
        .expect("Alice still exists");
    assert_eq!(
        after.realname, before.realname,
        "Alice's stored realname changed"
    );
    api.close().await;
}
