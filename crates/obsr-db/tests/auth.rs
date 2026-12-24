#![cfg(feature = "testing")]

use obsr_db::auth::groups::{GroupError, GroupRepository, PgGroups};
use obsr_db::auth::users::{
    OidcIdentity, PgUsers, Suspension, UserError, UserProfile, UserRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{GlobalRole, Login};
use tokio::sync::Barrier;

const ISSUER: &str = "https://idp.example.test";

const FIRST_TWENTY: [&str; 20] = [
    "Bound00", "Bound01", "Bound02", "Bound03", "Bound04", "Bound05", "Bound06", "Bound07",
    "Bound08", "Bound09", "Bound10", "Bound11", "Bound12", "Bound13", "Bound14", "Bound15",
    "Bound16", "Bound17", "Bound18", "Bound19",
];

const SEARCH_CASES: &[(&str, u8, &[&str])] = &[
    ("bE", 20, &["bEacon", "Beta", "bEx"]),
    ("A_", 20, &["a_B"]),
    ("a%", 20, &[]),
    (r"a\_", 20, &[]),
    ("eta", 20, &[]),
    ("missing", 20, &[]),
    ("älpha", 20, &[]),
    ("", 20, &[]),
    (" ", 20, &[]),
    ("\t\n", 20, &[]),
    ("be\0", 20, &[]),
    ("bound", 0, &[]),
    ("bound", 1, &["Bound00"]),
    ("bound", 20, &FIRST_TWENTY),
    ("bound", 21, &[]),
];

fn search_names() -> Vec<&'static str> {
    // The models reject non-ASCII names, so the folding check needs a raw SQL fixture.
    [
        "bEx", "axb", "xBeta", "Beta", "a_B", "bEacon", "Älpha", "Bound20",
    ]
    .into_iter()
    .chain(FIRST_TWENTY.into_iter().rev())
    .collect()
}

fn identity(subject: &str) -> OidcIdentity<'_> {
    OidcIdentity {
        issuer: ISSUER,
        subject,
    }
}

#[tokio::test]
async fn login_uses_the_binding_not_the_preferred_name() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let login = "Foo".parse().expect("valid login");
    let different_case = "foo".parse().expect("valid login");
    let mut tx = pool.begin().await.expect("begin authentication");
    let account = PgUsers
        .login_upsert(
            &mut tx,
            identity("subject"),
            &login,
            UserProfile {
                realname: Some("Original"),
                email: Some("User@example.test"),
            },
        )
        .await
        .expect("provision user");
    assert_eq!(account.login, login);
    assert_eq!(account.realname.as_deref(), Some("Original"));

    // OIDC subject case is significant even when the requested user login is identical.
    assert!(matches!(
        PgUsers
            .login_upsert(&mut tx, identity("Subject"), &login, UserProfile::default())
            .await,
        Err(UserError::LoginConflict)
    ));
    let other = PgUsers
        .login_upsert(
            &mut tx,
            identity("Subject"),
            &different_case,
            UserProfile {
                realname: None,
                email: Some("USER@example.test"),
            },
        )
        .await
        .expect("a differently cased login is available");
    assert_ne!(other.id, account.id);
    assert_eq!(other.login, different_case);
    tx.commit().await.expect("commit provisioning");

    let mut tx = pool.begin().await.expect("begin login refresh");
    let refreshed = PgUsers
        .login_upsert(
            &mut tx,
            identity("subject"),
            &different_case,
            UserProfile {
                realname: Some("Refreshed"),
                email: Some("user@EXAMPLE.test"),
            },
        )
        .await
        .expect("sync the originally bound account");
    assert_eq!(refreshed.id, account.id);
    assert_eq!(refreshed.login, login);
    assert_eq!(refreshed.realname.as_deref(), Some("Refreshed"));
    assert_eq!(refreshed.email.as_deref(), Some("user@EXAMPLE.test"));
    let by_login = PgUsers
        .get_by_login(&mut tx, &login)
        .await
        .expect("read the refreshed profile by login");
    let by_id = PgUsers
        .get_by_id(&mut tx, account.id)
        .await
        .expect("read the refreshed profile by ID");
    assert_eq!(by_id.as_ref(), Some(&refreshed));
    assert_eq!(by_id, by_login);
    assert!(
        PgUsers
            .get_by_id(&mut tx, i64::MAX)
            .await
            .expect("look up an unassigned ID")
            .is_none()
    );
    assert_eq!(
        PgUsers
            .find_by_email(&mut tx, "User@Example.test")
            .await
            .expect("find both profiles by email")
            .into_iter()
            .map(|user| user.id)
            .collect::<Vec<_>>(),
        [account.id, other.id],
    );
    tx.commit().await.expect("commit refreshed profile");

    let error = sqlx::query("UPDATE users SET login = 'renamed' WHERE id = $1")
        .bind(account.id)
        .execute(pool)
        .await
        .expect_err("a direct SQL writer cannot rename a user");
    assert!(matches!(UserError::from(error), UserError::Immutable));
    fixture.close().await;
}

#[tokio::test]
async fn identity_lookup_is_exact_and_works_in_read_only_transactions() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let primary = identity("shared");
    let secondary = OidcIdentity {
        issuer: "https://other-idp.example.test",
        ..primary
    };
    let mut tx = pool.begin().await.expect("begin provisioning");
    let first = PgUsers
        .login_upsert(
            &mut tx,
            primary,
            &"first".parse().expect("valid login"),
            UserProfile {
                realname: Some("First user"),
                email: Some("first@example.test"),
            },
        )
        .await
        .expect("provision the first issuer's account");
    let second = PgUsers
        .login_upsert(
            &mut tx,
            secondary,
            &"second".parse().expect("valid login"),
            UserProfile::default(),
        )
        .await
        .expect("provision the second issuer's account");
    tx.commit().await.expect("commit provisioning");

    let mut tx = pool.begin().await.expect("begin read-only lookup");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("disallow writes and row locks");
    for (binding, account) in [(primary, &first), (secondary, &second)] {
        let found = PgUsers
            .get_by_identity(&mut tx, binding)
            .await
            .expect("read the bound account");
        assert_eq!(found.as_ref(), Some(account));
    }
    for unbound in [
        identity("first"),
        identity("Shared"),
        OidcIdentity {
            issuer: "https://IDP.example.test",
            ..primary
        },
    ] {
        assert_eq!(
            PgUsers
                .get_by_identity(&mut tx, unbound)
                .await
                .expect("read an unbound identity without provisioning"),
            None,
            "neither a login match nor a case-insensitive identity match grants a binding",
        );
    }
    tx.commit().await.expect("end read-only lookup");

    let mut tx = pool.begin().await.expect("begin suspension");
    PgUsers
        .set_suspended(&mut tx, first.id, Suspension::Suspend)
        .await
        .expect("suspend the first account");
    let suspended = PgUsers
        .get_by_id(&mut tx, first.id)
        .await
        .expect("read updated account")
        .expect("suspended account still exists");
    assert!(suspended.suspended_at.is_some());
    assert_eq!(suspended.realname, first.realname);
    assert_eq!(suspended.email, first.email);
    tx.commit().await.expect("commit suspension");

    let mut tx = pool.begin().await.expect("begin second read-only lookup");
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("disallow writes and row locks");
    assert_eq!(
        PgUsers
            .get_by_identity(&mut tx, primary)
            .await
            .expect("read newly suspended account"),
        Some(suspended),
    );
    tx.commit().await.expect("end second read-only lookup");
    fixture.close().await;
}

#[tokio::test]
async fn simultaneous_first_logins_converge_even_with_different_preferred_names() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let first: Login = "first".parse().expect("valid login");
    let second: Login = "second".parse().expect("valid login");
    let start = Barrier::new(2);
    let provision = async |login: &Login| {
        let mut tx = pool.begin().await.expect("begin concurrent authentication");
        start.wait().await;
        let user = PgUsers
            .login_upsert(&mut tx, identity("same"), login, UserProfile::default())
            .await
            .expect("both logins resolve their identity");
        tx.commit().await.expect("commit concurrent authentication");
        user
    };
    let (a, b) = tokio::join!(provision(&first), provision(&second));
    assert_eq!((a.id, &a.login), (b.id, &b.login));
    let unused_login = if a.login == first { &second } else { &first };
    let mut conn = pool.acquire().await.expect("verify unused login");
    assert!(
        PgUsers
            .get_by_login(&mut conn, unused_login)
            .await
            .expect("read the losing preferred login")
            .is_none()
    );
    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn admin_binding_suspension_and_global_roles_remain_local() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let account_id: i64 =
        sqlx::query_scalar("INSERT INTO users (login) VALUES ('local') RETURNING id")
            .fetch_one(pool)
            .await
            .expect("seed a local account");
    let login = "local".parse().expect("valid login");
    let mut tx = pool.begin().await.expect("begin local administration");
    assert!(matches!(
        PgUsers
            .login_upsert(&mut tx, identity("sub"), &login, UserProfile::default())
            .await,
        Err(UserError::LoginConflict)
    ));
    PgUsers
        .bind_identity(&mut tx, account_id, identity("sub"))
        .await
        .expect("explicitly bind the account");
    PgUsers
        .bind_identity(&mut tx, account_id, identity("sub"))
        .await
        .expect("repeat the same binding");
    PgUsers
        .set_suspended(&mut tx, account_id, Suspension::Suspend)
        .await
        .expect("suspend the account");
    PgUsers
        .replace_global_roles(
            &mut tx,
            account_id,
            &[
                GlobalRole::Admin,
                GlobalRole::Staff,
                GlobalRole::User,
                GlobalRole::Admin,
            ],
        )
        .await
        .expect("set initial global roles");
    assert_eq!(
        PgUsers
            .global_roles(&mut tx, account_id)
            .await
            .expect("read roles"),
        [GlobalRole::Admin, GlobalRole::Staff],
    );
    PgUsers
        .replace_global_roles(&mut tx, account_id, &[GlobalRole::Moderator])
        .await
        .expect("replace every role");
    assert!(matches!(
        PgUsers
            .replace_global_roles(&mut tx, account_id, &[GlobalRole::Other("custom".into())])
            .await,
        Err(UserError::UnsupportedGlobalRole)
    ));
    assert_eq!(
        PgUsers
            .global_roles(&mut tx, account_id)
            .await
            .expect("read replacement"),
        [GlobalRole::Moderator],
    );
    let authenticated = PgUsers
        .login_upsert(&mut tx, identity("sub"), &login, UserProfile::default())
        .await
        .expect("resolve the explicitly bound account");
    assert_eq!(authenticated.id, account_id);
    assert!(authenticated.suspended_at.is_some());
    assert_eq!(
        PgUsers
            .get_by_id(&mut tx, account_id)
            .await
            .expect("look up the suspended account"),
        Some(authenticated),
    );
    PgUsers
        .set_suspended(&mut tx, account_id, Suspension::Lift)
        .await
        .expect("lift suspension");
    let active = PgUsers
        .get_by_id(&mut tx, account_id)
        .await
        .expect("read restored account")
        .expect("account still exists");
    assert_eq!(active.suspended_at, None);
    tx.commit().await.expect("commit administration");

    let mut tx = pool.begin().await.expect("test conflicting issuer binding");
    assert!(matches!(
        PgUsers
            .bind_identity(&mut tx, account_id, identity("new-sub"))
            .await,
        Err(UserError::IdentityConflict)
    ));
    tx.rollback().await.expect("roll back conflicting binding");
    fixture.close().await;
}

#[tokio::test]
async fn user_login_search_matches_only_active_literal_prefixes_in_order() {
    let fixture = TestDb::start().await;
    let mut conn = fixture
        .db()
        .pool()
        .acquire()
        .await
        .expect("acquire a connection");
    sqlx::query("INSERT INTO users (login) SELECT unnest($1::text[])")
        .bind(search_names())
        .execute(&mut *conn)
        .await
        .expect("seed searchable logins");
    sqlx::query(
        "INSERT INTO users (login, suspended_at)
         VALUES ('foo', NULL), ('Foo', NULL), ('FO', now()), (' Beta', NULL)",
    )
    .execute(&mut *conn)
    .await
    .expect("seed a folded tie, a preceding suspended login, and a space-prefixed login");

    let user_cases: &[(&str, u8, &[&str])] = &[
        ("fo", 20, &["Foo", "foo"]),
        ("fo", 1, &["Foo"]),
        (" bE", 20, &[" Beta"]),
    ];
    for &(prefix, limit, expected) in SEARCH_CASES.iter().chain(user_cases) {
        let matches = PgUsers
            .search_logins(&mut conn, prefix, limit)
            .await
            .unwrap_or_else(|error| {
                panic!("search logins for {prefix:?} (limit {limit}): {error}")
            });
        let logins: Vec<_> = matches.iter().map(Login::as_str).collect();
        assert_eq!(logins, expected, "prefix {prefix:?}, limit {limit}");
    }

    let error = PgUsers
        .search_logins(&mut conn, "Älpha", 20)
        .await
        .expect_err("exact non-ASCII spelling matches an invalid stored login");
    assert!(matches!(error, UserError::InvalidLogin(_)), "{error:?}");

    drop(conn);
    fixture.close().await;
}

#[tokio::test]
async fn mirrored_groups_use_ci_lookup_but_only_exact_claims_grant_membership() {
    let fixture = TestDb::start().await;
    let pool = fixture.db().pool();
    let user_id: i64 =
        sqlx::query_scalar("INSERT INTO users (login) VALUES ('member') RETURNING id")
            .fetch_one(pool)
            .await
            .expect("seed a user");
    let title = "Builders".parse().expect("valid group title");
    let wrong_case = "builders".parse().expect("valid group title");
    let reviewers = "Reviewers".parse().expect("valid group title");
    let unknown = "Unknown".parse().expect("valid group title");
    let mut tx = pool.begin().await.expect("begin group sync");
    let builders = PgGroups
        .sync_from_idp(&mut tx, &title, None)
        .await
        .expect("mirror the IdP group");
    let updated = PgGroups
        .sync_from_idp(&mut tx, &title, Some("build@example.test"))
        .await
        .expect("refresh the group's contact");
    assert_eq!(updated.id, builders.id);
    assert_eq!(updated.email.as_deref(), Some("build@example.test"));
    assert!(matches!(
        PgGroups.sync_from_idp(&mut tx, &wrong_case, None).await,
        Err(GroupError::TitleConflict)
    ));
    assert_eq!(
        PgGroups
            .get_by_title(&mut tx, &wrong_case)
            .await
            .expect("CI lookup")
            .expect("group exists"),
        updated
    );
    PgGroups
        .sync_from_idp(&mut tx, &reviewers, None)
        .await
        .expect("mirror a second group");
    PgGroups
        .sync_memberships(&mut tx, user_id, &[title.clone(), title, unknown])
        .await
        .expect("synchronize exact, duplicate and unknown claims");
    assert_eq!(
        PgGroups
            .members_of(&mut tx, builders.id)
            .await
            .expect("read members")
            .into_iter()
            .map(|user| user.id)
            .collect::<Vec<_>>(),
        [user_id],
    );

    PgGroups
        .sync_memberships(&mut tx, user_id, &[wrong_case, reviewers.clone()])
        .await
        .expect("replace groups from changed claims");
    assert!(
        PgGroups
            .members_of(&mut tx, builders.id)
            .await
            .expect("read members after mismatch")
            .is_empty()
    );
    assert_eq!(
        PgGroups
            .groups_of(&mut tx, user_id)
            .await
            .expect("read updated memberships")
            .into_iter()
            .map(|group| group.title)
            .collect::<Vec<_>>(),
        [reviewers],
    );
    PgGroups
        .sync_memberships(&mut tx, user_id, &[])
        .await
        .expect("clear memberships absent from the IdP");
    assert!(
        PgGroups
            .groups_of(&mut tx, user_id)
            .await
            .expect("read cleared memberships")
            .is_empty()
    );
    tx.commit().await.expect("commit group sync");
    fixture.close().await;
}

#[tokio::test]
async fn mirrored_groups_list_by_literal_ascii_case_insensitive_prefix() {
    let fixture = TestDb::start().await;
    let mut tx = fixture
        .db()
        .pool()
        .begin()
        .await
        .expect("begin group listing");
    assert!(
        PgGroups
            .list(&mut tx, None)
            .await
            .expect("list empty group table")
            .is_empty()
    );

    let beta = PgGroups
        .sync_from_idp(
            &mut tx,
            &"Beta".parse().expect("valid group title"),
            Some("beta@example.test"),
        )
        .await
        .expect("mirror Beta with its contact");
    for title in ["Zebra", "Builders", "axb", "a_b"] {
        PgGroups
            .sync_from_idp(&mut tx, &title.parse().expect("valid group title"), None)
            .await
            .expect("mirror group");
    }

    let all = PgGroups.list(&mut tx, None).await.expect("list all groups");
    let titles: Vec<_> = all.iter().map(|group| group.title.as_str()).collect();
    assert_eq!(titles, ["a_b", "axb", "Beta", "Builders", "Zebra"]);
    assert_eq!(
        PgGroups
            .list(&mut tx, Some(""))
            .await
            .expect("list groups with empty prefix"),
        all
    );

    for prefix in ["BE", "be"] {
        let matches = PgGroups
            .list(&mut tx, Some(prefix))
            .await
            .expect("list groups by ASCII case-insensitive prefix");
        assert_eq!(
            matches.as_slice(),
            std::slice::from_ref(&beta),
            "prefix {prefix:?}",
        );
        assert_eq!(matches[0].email.as_deref(), Some("beta@example.test"));
    }

    let matches = PgGroups
        .list(&mut tx, Some("a_"))
        .await
        .expect("list groups by literal underscore");
    let titles: Vec<_> = matches.iter().map(|group| group.title.as_str()).collect();
    assert_eq!(titles, ["a_b"]);

    for prefix in ["%", "a\\_", "be\0", "eta"] {
        assert!(
            PgGroups
                .list(&mut tx, Some(prefix))
                .await
                .expect("list groups with nonmatching prefix")
                .is_empty(),
            "prefix {prefix:?} must not match"
        );
    }
    tx.commit().await.expect("commit mirrored groups");
    fixture.close().await;
}

#[tokio::test]
async fn group_title_search_matches_literal_ascii_case_insensitive_prefixes_in_order() {
    let fixture = TestDb::start().await;
    let mut conn = fixture
        .db()
        .pool()
        .acquire()
        .await
        .expect("acquire a connection");
    sqlx::query("INSERT INTO groups (title) SELECT unnest($1::text[])")
        .bind(search_names())
        .execute(&mut *conn)
        .await
        .expect("seed searchable group titles");

    for &(prefix, limit, expected) in SEARCH_CASES {
        let matches = PgGroups
            .search_titles(&mut conn, prefix, limit)
            .await
            .unwrap_or_else(|error| {
                panic!("search titles for {prefix:?} (limit {limit}): {error}")
            });
        let titles: Vec<_> = matches.iter().map(|title| title.as_str()).collect();
        assert_eq!(titles, expected, "prefix {prefix:?}, limit {limit}");
    }

    let error = PgGroups
        .search_titles(&mut conn, "Älpha", 20)
        .await
        .expect_err("exact non-ASCII spelling matches an invalid stored group title");
    assert!(matches!(error, GroupError::InvalidName(_)), "{error:?}");

    drop(conn);
    fixture.close().await;
}
