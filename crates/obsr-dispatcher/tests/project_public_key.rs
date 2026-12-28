#![cfg(feature = "testing")]

mod common;

use anyhow::Context;
use common::{Fixture, Replica, assign};
use obsr_db::build::jobs::{BuildJobRepository, NewBuildJob, PgBuildJobs};
use obsr_db::build::resolve_target;
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::testing::TestRedis;
use obsr_dispatcher::{
    Clock,
    testing::{WORKER_BEARER, rpc_request},
};
use obsr_model::types::Prpa;
use obsr_proto::MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES;
use obsr_proto::worker::v1::{AssignJob, ProjectPublicKeyGetRequest};
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::types::KeyDetails;
use tonic::{Code, Status};

struct KeyFixture {
    name: &'static str,
    fingerprint: &'static str,
    armor: &'static str,
}

// GnuPG public exports of self-signed, non-expiring test keys.
const TARGET_KEY: KeyFixture = KeyFixture {
    name: "target",
    fingerprint: "CF91639A36B6B8FCF11B53F4FD4342F5C6A27C2D",
    armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEZ3SFgBYJKwYBBAHaRw8BAQdANTISKgstWmzoqj5Fik2evTl9vBWqNvfnnrcq
DS5iWtu0KU9CU1IgZml4dHVyZSB0YXJnZXQgPHRhcmdldEBleGFtcGxlLnRlc3Q+
iJMEExYKADsWIQTPkWOaNra4/PEbU/T9Q0L1xqJ8LQUCZ3SFgAIbAwULCQgHAgIi
AgYVCgkICwIEFgIDAQIeBwIXgAAKCRD9Q0L1xqJ8LYJQAP99LgWwgfmZqZFpz7gN
ScsjdX7wOq+zlc3CWCkDR+8UWgEAqq7DbMNvCQa40D8pv2djtPrN9hIYtwVfyEnW
rZ1xQgU=
=/wsO
-----END PGP PUBLIC KEY BLOCK-----
",
};

const ROTATED_KEY: KeyFixture = KeyFixture {
    name: "rotation",
    fingerprint: "F391D821AE59C5D352F4663E0B4DBF6C202C451A",
    armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEZ3SFgBYJKwYBBAHaRw8BAQdAya8AnyUm1PyfHwoiDLB0x3/S0WP0f0SvyUmN
2jLCTQK0LU9CU1IgZml4dHVyZSByb3RhdGlvbiA8cm90YXRpb25AZXhhbXBsZS50
ZXN0PoiTBBMWCgA7FiEE85HYIa5ZxdNS9GY+C02/bCAsRRoFAmd0hYACGwMFCwkI
BwICIgIGFQoJCAsCBBYCAwECHgcCF4AACgkQC02/bCAsRRo4cAEA1GlhfbYuIpxb
G2RKogab6n6GblxLiEdU8eJxkWnUyfwA/20jzXaJqjhgo7zd1A+H4cIP9lp4BQBJ
/h3mCJycreUI
=nhd8
-----END PGP PUBLIC KEY BLOCK-----
",
};

const NEAR_KEY: KeyFixture = KeyFixture {
    name: "near",
    fingerprint: "DA70791196819525426C68D10AB97AC486081F6F",
    armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEZ3SFgBYJKwYBBAHaRw8BAQdA6Br+zTWJiqqpsvg1UWIjLEP9ywX6sGCoxQpy
HCWH28m0JU9CU1IgZml4dHVyZSBuZWFyIDxuZWFyQGV4YW1wbGUudGVzdD6IkwQT
FgoAOxYhBNpweRGWgZUlQmxo0Qq5esSGCB9vBQJndIWAAhsDBQsJCAcCAiICBhUK
CQgLAgQWAgMBAh4HAheAAAoJEAq5esSGCB9vL6oA/3BXTowD4fL+Kp0MwvIgsVj+
g7vdqvtKy6UyLrVlU0xoAP4+BduKCBIRvbydI2S1MiVkPNpg5MkQwtyeL8M1sz6X
BQ==
=isTp
-----END PGP PUBLIC KEY BLOCK-----
",
};

const FAR_KEY: KeyFixture = KeyFixture {
    name: "far",
    fingerprint: "0097A0D800F9ACE0A6FA609D8C43F1C61B8302A6",
    armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEZ3SFgBYJKwYBBAHaRw8BAQdArjnkzP4lhd0NTOP0A1RB1tLHu3pxtENZLV4+
U7Qf9vW0I09CU1IgZml4dHVyZSBmYXIgPGZhckBleGFtcGxlLnRlc3Q+iJMEExYK
ADsWIQQAl6DYAPms4Kb6YJ2MQ/HGG4MCpgUCZ3SFgAIbAwULCQgHAgIiAgYVCgkI
CwIEFgIDAQIeBwIXgAAKCRCMQ/HGG4MCpgUMAP9+EHe+w8erfyqE95uFg9EV/PLe
NW3rXdolfG42nsSsUAD/ZeaoFbHoUA2iDHudrtLwpSScYiEHKwqaJ3Da9dYtUwk=
=39u+
-----END PGP PUBLIC KEY BLOCK-----
",
};

const GLOBAL_KEY: KeyFixture = KeyFixture {
    name: "global",
    fingerprint: "EB404842303568281375B17628A4A95A6D0B13E5",
    armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEZ3SFgBYJKwYBBAHaRw8BAQdAJoRCbGeyvq+G9JNyt9oYMVswVTJHCcbDXIIY
0etW1Jm0KU9CU1IgZml4dHVyZSBnbG9iYWwgPGdsb2JhbEBleGFtcGxlLnRlc3Q+
iJMEExYKADsWIQTrQEhCMDVoKBN1sXYopKlabQsT5QUCZ3SFgAIbAwULCQgHAgIi
AgYVCgkICwIEFgIDAQIeBwIXgAAKCRAopKlabQsT5WfKAQCOFgrg12Hy/hP3yLYV
owzkx1dA+idlSw8K60lmHNYdRAD+Jyym8McLJHKKp2EHZW1lwHHHKh0K2DlzH+3g
jJPa/wo=
=CxqC
-----END PGP PUBLIC KEY BLOCK-----
",
};

const SOURCE_KEY: KeyFixture = KeyFixture {
    name: "source",
    fingerprint: "DA9A1CF586B88F64763BB3A92ABA6C4AF5128B4F",
    armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEZ3SFgBYJKwYBBAHaRw8BAQdA/Aqkm/Vs5B7sNHq7uKBPH/UULtponjbsV0Cd
2AfjSdO0KU9CU1IgZml4dHVyZSBzb3VyY2UgPHNvdXJjZUBleGFtcGxlLnRlc3Q+
iJMEExYKADsWIQTamhz1hriPZHY7s6kqumxK9RKLTwUCZ3SFgAIbAwULCQgHAgIi
AgYVCgkICwIEFgIDAQIeBwIXgAAKCRAqumxK9RKLT02eAQDfaYVUVG295vMWokKu
lmPLULFIaTXhkQNqjwSGm58C4AD+Ool2w33Ee7iV7m5uy+WXoX+pCVYa+dm80ROH
xNOn4w4=
=M1/P
-----END PGP PUBLIC KEY BLOCK-----
",
};

impl KeyFixture {
    async fn install(
        &self,
        fixture: &Fixture,
        project_id: Option<i64>,
        armor: &str,
    ) -> anyhow::Result<i64> {
        let mut tx = fixture.db().pool().begin().await?;
        let user_id = format!("OBSR fixture {0} <{0}@example.test>", self.name);
        let row = PgSigningKeys
            .create_or_replace(
                &mut tx,
                project_id,
                &NewSigningKey {
                    fingerprint: self.fingerprint,
                    algorithm: "EdDSA",
                    key_size: 255,
                    user_id: &user_id,
                    public_key: armor,
                    ssl_certificate: None,
                    expires_at: None,
                },
                &WrappedSecret::new("fixture-kek".into(), b"wrapped fixture key".to_vec()),
            )
            .await?;
        tx.commit().await?;
        Ok(row.id)
    }
}

struct LinkedProjects {
    target: i64,
    near: i64,
    far: i64,
    source: i64,
}

async fn seed_linked_target(fixture: &Fixture) -> anyhow::Result<LinkedProjects> {
    let prpa: Prpa = "Test:Near:Target/standard/x86_64".parse()?;
    let mut tx = fixture.db().pool().begin().await?;
    let far = PgProjects
        .get_by_name(&mut tx, &"Test".parse()?)
        .await?
        .context("fixture root project not found")?;
    let near = PgProjects.create(&mut tx, &"Test:Near".parse()?).await?;
    let project = PgProjects.create(&mut tx, prpa.project()).await?;
    let source = PgProjects.create(&mut tx, &"Source".parse()?).await?;
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: prpa.repository().clone(),
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: Vec::new(),
                        architectures: vec![prpa.arch().clone()],
                    }],
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await?;
    let target = resolve_target(&mut tx, &prpa)
        .await?
        .context("fixture target not found")?;
    let srcmd5 = "0123456789abcdef0123456789abcdef";
    let buildinfo = format!(
        r#"<buildinfo project="Test:Near:Target" repository="standard" package="linked"><project>Source</project><arch>x86_64</arch><srcmd5>{srcmd5}</srcmd5><file>linked.spec</file></buildinfo>"#
    );
    PgBuildJobs
        .create(
            &mut tx,
            &fixture.jobs.epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target: &target,
                package_name: &"linked".parse()?,
                job_name: "linked",
                srcmd5: &srcmd5.parse()?,
                verifymd5: None,
                meta: "abc\n",
                meta_md5: &"900150983cd24fb0d6963f7d28e17f72".parse()?,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo: &buildinfo,
                sign: false,
                dispatch_score: 0.0,
            },
        )
        .await?;
    tx.commit().await?;
    Ok(LinkedProjects {
        target: project.id,
        near: near.id,
        far: far.id,
        source: source.id,
    })
}

async fn public_key(replica: &Replica, job: &AssignJob) -> Result<Vec<u8>, Status> {
    let body = ProjectPublicKeyGetRequest {
        job_id: job.job_id,
        attempt: job.attempt,
    };
    let request = rpc_request(body, WORKER_BEARER, Some(&job.capability_token))
        .expect("valid gRPC metadata fixture");
    let response = replica.project_public_key().get(request).await?;
    Ok(response.into_inner().public_key_armored)
}

async fn expect_key(
    replica: &Replica,
    job: &AssignJob,
    expected: &KeyFixture,
) -> anyhow::Result<()> {
    let armor = public_key(replica, job).await?;
    let (cert, _) = SignedPublicKey::from_armor_single(armor.as_slice())?;
    assert_eq!(
        hex::encode_upper(cert.fingerprint().as_bytes()),
        expected.fingerprint,
        "expected the {} key",
        expected.name
    );
    cert.verify_bindings()?;
    Ok(())
}

async fn retire_project_key(fixture: &Fixture, project_id: i64) -> anyhow::Result<()> {
    let mut tx = fixture.db().pool().begin().await?;
    PgSigningKeys
        .retire_project_key(&mut tx, project_id)
        .await?
        .context("fixture project key to retire")?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn follows_the_target_hierarchy_and_reads_rotation_on_the_same_lease() -> anyhow::Result<()> {
    let (fixture, redis) = tokio::join!(Fixture::start(), TestRedis::start());
    let projects = seed_linked_target(&fixture).await?;
    SOURCE_KEY
        .install(&fixture, Some(projects.source), SOURCE_KEY.armor)
        .await?;
    let replica = fixture.replica(Some(redis.redis().clone())).await;
    let mut worker = replica.worker("project-public-key-worker", 1).await;
    let job = assign(&mut worker).await;

    let missing = public_key(&replica, &job)
        .await
        .expect_err("the linked source key is not a fallback for the build target");
    assert_eq!(missing.code(), Code::NotFound);

    let global_id = GLOBAL_KEY.install(&fixture, None, GLOBAL_KEY.armor).await?;
    for (project_id, key) in [
        (projects.far, &FAR_KEY),
        (projects.near, &NEAR_KEY),
        (projects.target, &TARGET_KEY),
    ] {
        key.install(&fixture, Some(project_id), key.armor).await?;
    }
    expect_key(&replica, &job, &TARGET_KEY).await?;

    ROTATED_KEY
        .install(&fixture, Some(projects.target), ROTATED_KEY.armor)
        .await?;
    expect_key(&replica, &job, &ROTATED_KEY).await?;

    for (project_id, next) in [
        (projects.target, &NEAR_KEY),
        (projects.near, &FAR_KEY),
        (projects.far, &GLOBAL_KEY),
    ] {
        retire_project_key(&fixture, project_id).await?;
        expect_key(&replica, &job, next).await?;
    }

    // There is no global retirement API. Remove just the seeded global row.
    sqlx::query("DELETE FROM signing_keys WHERE id = $1")
        .bind(global_id)
        .execute(fixture.db().pool())
        .await?;
    let missing = public_key(&replica, &job)
        .await
        .expect_err("all target scopes and the global fallback are now missing");
    assert_eq!(missing.code(), Code::NotFound);

    drop((worker, replica));
    redis.close().await;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_and_oversize_selected_armor_without_ancestor_fallback()
-> anyhow::Result<()> {
    let (fixture, redis) = tokio::join!(Fixture::start(), TestRedis::start());
    let projects = seed_linked_target(&fixture).await?;
    NEAR_KEY
        .install(&fixture, Some(projects.near), NEAR_KEY.armor)
        .await?;
    let replica = fixture.replica(Some(redis.redis().clone())).await;
    let mut worker = replica.worker("project-public-key-worker", 1).await;
    let job = assign(&mut worker).await;
    expect_key(&replica, &job, &NEAR_KEY).await?;

    // Inflate the armor header without modifying the signed OpenPGP packets.
    let prefix = "\nComment: ";
    let padding = "x"
        .repeat(MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES + 1 - TARGET_KEY.armor.len() - prefix.len());
    let oversize = TARGET_KEY
        .armor
        .replacen("\n\n", &format!("{prefix}{padding}\n\n"), 1);
    for (description, armor) in [
        ("invalid", "not an OpenPGP public key"),
        ("oversize", oversize.as_str()),
    ] {
        TARGET_KEY
            .install(&fixture, Some(projects.target), armor)
            .await?;
        let error = public_key(&replica, &job)
            .await
            .expect_err("a bad selected row must not be served or fall back to its ancestor");
        assert_eq!(error.code(), Code::Internal, "{description} selected row");
    }

    let expired = TARGET_KEY
        .install(&fixture, Some(projects.target), TARGET_KEY.armor)
        .await?;
    sqlx::query("UPDATE signing_keys SET expires_at = $1 WHERE id = $2")
        .bind(fixture.clock.now())
        .bind(expired)
        .execute(fixture.db().pool())
        .await?;
    let error = public_key(&replica, &job)
        .await
        .expect_err("valid armor does not override an expired database row");
    assert_eq!(error.code(), Code::Internal);

    retire_project_key(&fixture, projects.target).await?;
    expect_key(&replica, &job, &NEAR_KEY).await?;

    drop((worker, replica));
    redis.close().await;
    fixture.close().await;
    Ok(())
}
