mod common;

use obsr_db::auth::users::{
    OidcIdentity, PgUsers, Suspension, UserError, UserProfile, UserRepository,
};
use obsr_db::{migrate, testing::TestDb};
use tempfile::tempdir;

use common::{DatabaseYaml, admin};

#[tokio::test]
async fn provisions_an_oidc_account_without_changing_existing_accounts() -> anyhow::Result<()> {
    let db = TestDb::empty().await;
    migrate::run(db.db()).await?;
    let dir = tempdir()?;
    let config = DatabaseYaml::from_fixture(&db)?.write(dir.path())?;
    let pool = db.db().pool();
    let login = "admin".parse()?;
    let identity = OidcIdentity {
        issuer: "https://sso.example.invalid/realms/staging",
        subject: "initial-subject",
    };
    let ensure = |login: &str, subject: &str| {
        admin()
            .args(["user", "ensure", "--config"])
            .arg(&config)
            .args([
                "--login",
                login,
                "--issuer",
                identity.issuer,
                "--subject",
                subject,
            ])
            .output()
    };
    for _ in 0..2 {
        let output = ensure("admin", identity.subject)?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let mut tx = pool.begin().await?;
    let provisioned = PgUsers
        .get_by_login(&mut tx, &login)
        .await?
        .expect("ensure should create the account");
    assert!(
        PgUsers
            .global_roles(&mut tx, provisioned.id)
            .await?
            .is_empty()
    );
    let profile = UserProfile {
        realname: Some("Staging Admin"),
        email: Some("staging-admin@example.invalid"),
    };
    let signed_in = PgUsers
        .login_upsert(&mut tx, identity, &login, profile)
        .await?;
    assert_eq!(
        signed_in.id, provisioned.id,
        "the first login must reuse the account"
    );
    PgUsers
        .set_suspended(&mut tx, signed_in.id, Suspension::Suspend)
        .await?;
    let existing = PgUsers
        .get_by_login(&mut tx, &login)
        .await?
        .expect("the signed-in account should still exist");
    tx.commit().await?;

    for subject in [identity.subject, "different-subject"] {
        let output = ensure("admin", subject)?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let collision = ensure("other", identity.subject)?;
    assert!(
        !collision.status.success(),
        "an OIDC binding cannot be reused for another login"
    );

    let mut tx = pool.begin().await?;
    let unchanged = PgUsers
        .get_by_login(&mut tx, &login)
        .await?
        .expect("account was removed");
    assert_eq!(unchanged, existing);
    assert!(
        PgUsers
            .get_by_login(&mut tx, &"other".parse()?)
            .await?
            .is_none()
    );
    let wrong_identity = OidcIdentity {
        subject: "different-subject",
        ..identity
    };
    assert!(matches!(
        PgUsers
            .login_upsert(&mut tx, wrong_identity, &login, profile)
            .await,
        Err(UserError::LoginConflict)
    ));
    tx.rollback().await?;
    db.close().await;
    Ok(())
}
