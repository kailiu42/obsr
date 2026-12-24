use pgp::composed::{Deserializable as _, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{
    SignatureConfig, SignatureType as PgpSignatureType, Subpacket, SubpacketData, UserId,
};
use pgp::types::{
    ExpirationDuration, KeyDetails as _, PacketHeaderVersion, Password, SignedUser, Tag, Timestamp,
};
use tonic::Code;

use super::{Fault, SignatureType, TEST_TOKEN, TestSigner};
use crate::sign::apk::ApkPublicKey;
use crate::sign::proto::ApkV2Purpose;
use crate::sign::{PublicKeyInfo, SignPesignDigestsRequest};

#[tokio::test]
async fn projected_credentials_are_reread_between_requests() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Binary, None)
        .await
        .expect("authorize prepare with the current projection");
    tokio::fs::write(signer._token.path(), "wrong-test-token")
        .await
        .expect("rotate projected token");
    let apk_error = client
        .sign_apk_v2_digest("Example", &prepared, ApkV2Purpose::Package, [0; 32])
        .await
        .expect_err("APK signing also rejects stale credentials");
    assert_eq!(apk_error.code(), Code::Unauthenticated);
    let digest = prepared.digest(b"package header").expect("digest header");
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
async fn pesign_verifies_the_ordered_batch_and_refuses_signatures_for_other_digests() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Binary, None)
        .await
        .expect("prepare the fixture key");
    let request = SignPesignDigestsRequest {
        project: "Example".into(),
        job_id: 42,
        job_attempt: 2,
        task_id: 17,
        claim_attempt: 1,
        key_id: prepared.key_id(),
        fingerprint: prepared.fingerprint().into(),
        cert_der_sha256: vec![8; 32],
        sha256: vec![vec![0; 32], vec![1; 32]],
    };
    let signatures = client
        .sign_pesign_digests(request.clone(), signer.public_key())
        .await
        .expect("sign and verify both digests");
    let [first, second]: [_; 2] = signatures.try_into().expect("exactly two signatures");
    let public = ApkPublicKey::from_armored(signer.public_key(), prepared.fingerprint())
        .expect("read RSA verification key");
    public
        .verify(&[0; 32], &first)
        .expect("verify first digest");
    public
        .verify(&[1; 32], &second)
        .expect("verify second digest");
    public
        .verify(&[1; 32], &first)
        .expect_err("digests cannot be interchanged");

    signer.set_fault(Fault::BadSignature);
    assert_eq!(
        client
            .sign_pesign_digests(request, signer.public_key())
            .await
            .expect_err("a valid RSA signature for a different digest must be rejected")
            .code(),
        Code::DataLoss
    );
}

#[tokio::test]
async fn apk_key_rejects_multiple_self_certified_mailboxes() {
    let signer = TestSigner::new().await.expect("start test signer");
    let (mut public, _) =
        SignedPublicKey::from_string(signer.public_key()).expect("parse fixture certificate");
    let fingerprint = public.fingerprint();
    let uid = UserId::from_str(PacketHeaderVersion::New, "Other <other@example.test>")
        .expect("create a second UID");
    let mut config = SignatureConfig::v4(
        PgpSignatureType::CertPositive,
        public.algorithm(),
        HashAlgorithm::Sha256,
    );
    config.hashed_subpackets = [
        SubpacketData::SignatureCreationTime(public.created_at()),
        SubpacketData::IssuerFingerprint(fingerprint.clone()),
    ]
    .into_iter()
    .map(|data| Subpacket::regular(data).expect("build test subpacket"))
    .collect();
    let certification = config
        .sign_certification(
            &signer.fixture.signer.primary_key,
            &public.primary_key,
            &Password::empty(),
            Tag::UserId,
            &uid,
        )
        .expect("self-certify the second UID");

    public
        .details
        .users
        .push(SignedUser::new(uid, vec![certification]));
    let armored = public
        .to_armored_string(Default::default())
        .expect("armor certificate with two certified UIDs");
    assert_eq!(
        ApkPublicKey::from_armored(&armored, &fingerprint.to_string())
            .expect_err("do not choose between certified user IDs")
            .code(),
        Code::DataLoss,
    );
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
