use pgp::composed::{Deserializable as _, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{SignatureConfig, SignatureType as PgpSignatureType, Subpacket, SubpacketData};
use pgp::types::{ExpirationDuration, KeyDetails as _, Password, Tag, Timestamp};
use tonic::Code;

use super::{SignatureType, TEST_TOKEN, TestSigner};
use crate::sign::PublicKeyInfo;

#[tokio::test]
async fn projected_credentials_are_reread_between_requests() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Binary, None)
        .await
        .expect("authorize prepare with the current projection");
    let digest = prepared.digest(b"package header").expect("digest header");

    tokio::fs::write(signer._token.path(), "wrong-test-token")
        .await
        .expect("rotate projected token");
    let error = digest.sign(&client).await.expect_err("reject stale bearer");
    assert_eq!(error.code(), Code::Unauthenticated);

    tokio::fs::write(signer._token.path(), TEST_TOKEN)
        .await
        .expect("restore projected token");
    let _ = client
        .prepare("Example", SignatureType::Binary, None)
        .await
        .expect("recover without rebuilding the gRPC client");
}

#[tokio::test]
async fn newer_direct_expiration_overrides_uid_and_revoked_uid_is_rejected() {
    let signer = TestSigner::new().await.expect("start test signer");
    let credential = &signer.fixture.signer.primary_key;
    let (mut public, _) =
        SignedPublicKey::from_string(signer.public_key()).expect("parse fixture certificate");
    let certified = public.details.users[0].signatures[0]
        .created()
        .expect("self-certification time")
        .as_secs();
    let config = |kind, created| {
        let mut config = SignatureConfig::v4(kind, public.algorithm(), HashAlgorithm::Sha256);
        config.hashed_subpackets = [
            SubpacketData::SignatureCreationTime(Timestamp::from_secs(created)),
            SubpacketData::IssuerFingerprint(public.fingerprint()),
        ]
        .into_iter()
        .map(|data| Subpacket::regular(data).expect("build test subpacket"))
        .collect();
        config
    };
    let mut direct = config(PgpSignatureType::Key, certified + 1);
    direct.hashed_subpackets.push(
        Subpacket::regular(SubpacketData::KeyExpirationTime(
            ExpirationDuration::from_secs(std::num::NonZeroU32::new(86400).expect("one day")),
        ))
        .expect("expiration subpacket"),
    );
    let direct = direct
        .sign_key(credential, &Password::empty(), &public.primary_key)
        .expect("sign newer direct certification with an expiry");
    let revoked_uid = config(PgpSignatureType::CertRevocation, certified + 2)
        .sign_certification(
            credential,
            &public.primary_key,
            &Password::empty(),
            Tag::UserId,
            &public.details.users[0].id,
        )
        .expect("sign UID revocation");

    public.details.direct_signatures.push(direct);
    let armored = public
        .to_armored_string(Default::default())
        .expect("armor expiring certificate");
    let info = PublicKeyInfo::from_armored(&armored).expect("read effective expiry");
    assert_eq!(
        info.userid,
        "OBSR test signing key <signer@example.invalid>"
    );
    assert_eq!(
        info.expires,
        Some(u64::from(public.created_at().as_secs()) + 86400)
    );

    public.details.users[0].signatures.push(revoked_uid);
    let armored = public
        .to_armored_string(Default::default())
        .expect("armor certificate with revoked UID");
    assert!(
        PublicKeyInfo::from_armored(&armored).is_err(),
        "the only certified UID has been revoked"
    );
}
