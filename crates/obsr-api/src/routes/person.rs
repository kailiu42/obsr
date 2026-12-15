use std::str;

use axum::Extension;
use axum::body::Bytes;
use axum::extract::rejection::{ExtensionRejection, PathRejection};
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::Response;
use obsr_db::auth::users::{PgUsers, User, UserRepository};
use obsr_model::types::{GlobalRole, Login};
use obsr_model::xml::person::Watchlist;
use obsr_model::xml::status::StatusItem;
use obsr_model::xml::{ApiStatus, Person};
use sqlx::PgConnection;

use crate::app::AppState;
use crate::authz::Subject;
use crate::error::ApiError;
use crate::{cmd, xml};

pub(super) async fn find_user(conn: &mut PgConnection, login: &Login) -> Result<User, ApiError> {
    PgUsers
        .get_by_login(conn, login)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::missing)
}

pub(super) fn can_edit(actor: &Subject, user: &User) -> bool {
    actor.user_id() == Some(user.id) || actor.is_admin()
}

fn profile(user: User, global_roles: Vec<GlobalRole>) -> Person {
    let is_admin = global_roles.contains(&GlobalRole::Admin);
    Person {
        login: user.login,
        email: Some(user.email.unwrap_or_default()),
        realname: user.realname,
        owner: None,
        state: Some(
            if user.suspended_at.is_some() {
                "locked"
            } else {
                "confirmed"
            }
            .into(),
        ),
        global_roles,
        ignore_auth_services: is_admin.then_some(false),
        watchlist: None,
    }
}

pub(super) async fn show(
    State(state): State<AppState>,
    login: Result<Path<Login>, PathRejection>,
    actor: Result<Extension<Subject>, ExtensionRejection>,
) -> Result<Response, ApiError> {
    let Path(login) = login.map_err(|_| ApiError::missing())?;
    let Extension(actor) = actor.map_err(ApiError::internal)?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let user = find_user(&mut conn, &login).await?;
    let expose_watchlist = can_edit(&actor, &user);
    let roles = PgUsers
        .global_roles(&mut conn, user.id)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);

    let mut person = profile(user, roles);
    person.watchlist = expose_watchlist.then(Watchlist::default);
    xml::response(&person)
}

pub(super) async fn command(method: Method, uri: Uri) -> ApiError {
    cmd::rejection(&method, &uri).unwrap_or_else(|| {
        // The collection command is constrained by the upstream router. Item
        // commands enter the controller even when the command is unrecognized.
        if uri.path() == cmd::PERSON {
            ApiError::missing()
        } else {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "unknown_command",
                "Unknown command",
            )
        }
    })
}

pub(super) async fn update(
    State(state): State<AppState>,
    login: Result<Path<Login>, PathRejection>,
    actor: Result<Extension<Subject>, ExtensionRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    if let Some(rejection) = cmd::rejection(request.method(), request.uri()) {
        return Err(rejection);
    }

    let Path(login) = login.map_err(|_| ApiError::missing())?;
    let Extension(actor) = actor.map_err(ApiError::internal)?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let Some(user) = PgUsers
        .get_by_login(&mut conn, &login)
        .await
        .map_err(ApiError::internal)?
    else {
        // OBS treats a missing login as account creation only for admins.
        return Err(if actor.is_admin() {
            cmd::idp_managed_account()
        } else {
            ApiError::missing()
        });
    };
    if !can_edit(&actor, &user) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "change_userinfo_no_permission",
            "No permission to change user information",
        ));
    }
    let roles = PgUsers
        .global_roles(&mut conn, user.id)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);

    let body = Bytes::from_request(request, &state).await.map_err(|err| {
        if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Could not read request body",
            )
        }
    })?;
    respond_to_update(&body, profile(user, roles))
}

fn respond_to_update(body: &[u8], mut current: Person) -> Result<Response, ApiError> {
    let invalid_xml =
        || ApiError::new(StatusCode::BAD_REQUEST, "invalid_xml", "Invalid person XML");
    let text = str::from_utf8(body).map_err(|_| invalid_xml())?;
    let mut requested: Person =
        obsr_model::xml::from_str_strict(text).map_err(|_| invalid_xml())?;

    // Role ordering is not part of the requested change.
    requested.global_roles.sort_unstable();
    current.global_roles.sort_unstable();
    if requested.login != current.login
        || requested.email.as_deref().unwrap_or_default()
            != current.email.as_deref().unwrap_or_default()
        || requested.realname != current.realname
        || requested.owner != current.owner
        || requested.state != current.state
        || requested.global_roles != current.global_roles
        || requested.ignore_auth_services.unwrap_or_default()
            != current.ignore_auth_services.unwrap_or_default()
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "unsupported",
            "Manage your profile through your identity provider (IdP).",
        ));
    }

    if requested
        .watchlist
        .is_some_and(|watchlist| !watchlist.entries.is_empty())
    {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_implemented",
            "Watchlist updates are not implemented.",
        ));
    }

    xml::response(&ApiStatus {
        code: "ok".into(),
        origin: None,
        items: vec![StatusItem::Summary("Ok".into())],
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use axum::body::to_bytes;
    use axum::response::IntoResponse;

    use super::*;

    const PROFILE: &str = "<person><login>alice</login><email>alice@example.org</email>\
        <realname>Alice</realname><state>confirmed</state><globalrole>Admin</globalrole>\
        <globalrole>Staff</globalrole><ignore_auth_services>false</ignore_auth_services></person>";

    fn update(body: &[u8]) -> Response {
        let current = obsr_model::xml::from_str(PROFILE).expect("test profile decodes");
        respond_to_update(body, current).unwrap_or_else(IntoResponse::into_response)
    }

    #[tokio::test]
    async fn profile_snapshot_accepts_role_reordering_and_an_empty_watchlist() {
        let reordered = PROFILE
            .replace(
                "<globalrole>Admin</globalrole><globalrole>Staff</globalrole>",
                "<globalrole>Staff</globalrole><globalrole>Admin</globalrole>",
            )
            .replace("</person>", "<watchlist/></person>");
        let response = update(reordered.as_bytes());
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 4096)
            .await
            .expect("status body");
        let document = str::from_utf8(&body).expect("UTF-8 status XML");
        let status: ApiStatus = obsr_model::xml::from_str(document).expect("decode status");
        assert_eq!(status.code, "ok");

        let schema = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../obsr-model/tests/data/upstream/schema/status.rng");
        let mut validator = Command::new("xmllint")
            .args(["--nonet", "--noout", "--relaxng"])
            .arg(schema)
            .arg("-")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("install xmllint to validate the OBS status response");
        validator
            .stdin
            .take()
            .expect("validator stdin")
            .write_all(&body)
            .expect("send status XML");
        let output = validator
            .wait_with_output()
            .expect("wait for schema validation");
        assert!(
            output.status.success(),
            "status.rng rejected response: {}",
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn profile_snapshot_rejects_changes_to_each_identity_managed_field() {
        for (old, new) in [
            ("alice</login>", "bob</login>"),
            ("alice@example.org", "changed@example.org"),
            ("Alice</realname>", "New name</realname>"),
            ("confirmed", "locked"),
            ("Staff</globalrole>", "Moderator</globalrole>"),
            ("</person>", "<owner userid=\"bob\"/></person>"),
            ("false", "true"),
            ("<email>alice@example.org</email>", ""),
        ] {
            let body = PROFILE.replace(old, new);
            let response = update(body.as_bytes());
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{body}");
            assert_eq!(
                response.headers()[crate::error::ERROR_CODE],
                "unsupported",
                "{body}",
            );
        }
    }

    #[test]
    fn profile_snapshot_never_discards_a_watchlist_update() {
        let body = PROFILE.replace(
            "</person>",
            "<watchlist><request number=\"15\"/></watchlist></person>",
        );
        let response = update(body.as_bytes());
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(
            response.headers()[crate::error::ERROR_CODE],
            "not_implemented"
        );

        let unknown_entry =
            PROFILE.replace("</person>", "<watchlist><unknown/></watchlist></person>");
        assert_eq!(
            update(unknown_entry.as_bytes()).status(),
            StatusCode::BAD_REQUEST
        );
    }
}
