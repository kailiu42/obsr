#![cfg(feature = "sign-testing")]

use obsr_storage_client::sign::PublicKeyInfo;
use obsr_storage_client::sign::proto::SignatureType;
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use pgp::composed::{CleartextSignedMessage, Deserializable as _, DetachedSignature};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::KeyDetails as _;
use tonic::Code;

#[tokio::test]
async fn binary_and_armor_verify_independently_against_the_original_bytes() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let header = b"\xf0\0example\n\r\n";
    let created = 1_700_000_300;
    let mut first = None;
    for _ in 0..2 {
        let signed = client
            .prepare("Example", SignatureType::Binary, Some(created))
            .await
            .expect("resolve signing key")
            .digest(header)
            .expect("digest binary content")
            .sign(&client)
            .await
            .expect("sign and verify package header");

        let bytes = signed.to_binary().expect("serialize signature packet");
        let binary =
            DetachedSignature::from_bytes(bytes.as_slice()).expect("parse signature packet");
        let armor = signed.to_armored().expect("armor signature packet");
        let (armored, _) = DetachedSignature::from_string(&armor).expect("parse armored signature");

        for signature in [binary, armored] {
            signature
                .verify(signed.public_key(), header)
                .expect("verify independently against header bytes");
            assert!(signature.verify(signed.public_key(), b"changed").is_err());
            assert_eq!(signature.signature.hash_alg(), Some(HashAlgorithm::Sha256));
            assert_eq!(
                signature.signature.created().map(|time| time.as_secs()),
                Some(created)
            );
            let issuer = signed.public_key().legacy_key_id();
            assert_eq!(signature.signature.issuer_key_id(), [&issuer]);
            let fingerprint = signed.public_key().fingerprint();
            assert_eq!(signature.signature.issuer_fingerprint(), [&fingerprint]);
        }
        if let Some(first) = first.as_ref() {
            assert_eq!(
                first, &bytes,
                "retry must produce identical signature bytes"
            );
        } else {
            first = Some(bytes);
        }
    }
}

#[tokio::test]
async fn cleartext_armor_round_trips_dashes_line_endings_and_trailing_whitespace() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let text = "- item \t \nnext\r\n\t\rlast line \t\r";
    let signed = client
        .prepare("Example", SignatureType::Text, Some(1_700_000_300))
        .await
        .expect("prepare text signature")
        .digest_cleartext(text)
        .expect("digest canonical cleartext")
        .sign(&client)
        .await
        .expect("sign and verify text");
    let key = signed.public_key().clone();
    let armor = signed.cleartext(text).expect("encode cleartext message");
    let (message, _) =
        CleartextSignedMessage::from_string(&armor).expect("parse cleartext message");
    assert_eq!(message.signed_text(), "- item\r\nnext\r\n\r\nlast line\r\n");
    message.verify(&key).expect("verify decoded cleartext");

    let signed = client
        .prepare("Example", SignatureType::Text, Some(1_700_000_300))
        .await
        .expect("prepare text signature")
        .digest_text("a\nb\n")
        .expect("digest detached text")
        .sign(&client)
        .await
        .expect("sign and verify text");
    let bytes = signed.to_binary().expect("serialize signature");
    let packet = DetachedSignature::from_bytes(bytes.as_slice()).expect("parse text signature");
    packet
        .verify(signed.public_key(), b"a\r\nb\r\n")
        .expect("text signature matches CRLF content");
    assert_eq!(
        signed
            .cleartext("a\nother\n")
            .expect_err("reject modified text")
            .code(),
        Code::InvalidArgument
    );
}

#[tokio::test]
async fn faults_prevent_a_verified_signature_from_being_returned() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    for (fault, code) in [
        (Fault::Unavailable, Code::Unavailable),
        (Fault::MissingKey, Code::NotFound),
    ] {
        signer.set_fault(fault);
        let error = client
            .prepare("Example", SignatureType::Binary, None)
            .await
            .expect_err("prepare should propagate the signer error");
        assert_eq!(error.code(), code);
    }

    for (fault, code) in [
        (Fault::BackendError, Code::Internal),
        (Fault::BadSignature, Code::DataLoss),
        (Fault::MissingKey, Code::FailedPrecondition),
    ] {
        signer.set_fault(Fault::None);
        let digest = client
            .prepare("Example", SignatureType::Binary, None)
            .await
            .expect("prepare while signer is available")
            .digest(b"package header")
            .expect("digest binary content");
        signer.set_fault(fault);
        let error = digest
            .sign(&client)
            .await
            .expect_err("no signed state on signer failure");
        assert_eq!(error.code(), code, "fault: {fault:?}");
    }
}

#[tokio::test]
async fn public_key_metadata_reports_the_certified_identity_and_expiration() {
    let signer = TestSigner::new().await.expect("start test signer");
    let info = PublicKeyInfo::from_armored(signer.public_key()).expect("parse fixture metadata");
    assert_eq!(info.algo, "RSA");
    assert_eq!(info.keysize, 2048);
    assert_eq!(
        info.userid,
        "OBSR test signing key <signer@example.invalid>"
    );
    assert_eq!(info.expires, None);
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Binary, Some(1))
        .await
        .expect("resolve key");
    assert_eq!(
        prepared.created(),
        1_700_000_000,
        "use signer-clamped creation time"
    );
    assert_eq!(info.fingerprint.replace(' ', ""), prepared.fingerprint());
    assert!(info.fingerprint.split(' ').all(|group| group.len() == 4));
    assert_eq!(info.keyid, &prepared.fingerprint()[24..]);
}
