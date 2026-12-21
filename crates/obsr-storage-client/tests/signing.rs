#![cfg(feature = "sign-testing")]

use std::io::{self, Read};

use flate2::bufread::GzDecoder;
use obsr_storage_client::sign::PublicKeyInfo;
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::openpgp::{verify_armored_detached, verify_binary_detached};
use obsr_storage_client::sign::proto::{ApkV2Purpose, SignatureType};
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use pgp::composed::{
    CleartextSignedMessage, Deserializable as _, DetachedSignature, SignedPublicKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::KeyDetails as _;
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha2::{Digest as _, Sha256};
use tonic::Code;

const CREATED: u32 = 1_700_000_300;

#[test]
fn pgp_0_22_1_certificate_and_signatures_remain_compatible() {
    // Captured through TestSigner and SignClient before the pgp 0.23 upgrade.
    const PUBLIC_KEY: &str = include_str!("fixtures/pgp-0.22.1/public-key.asc");
    const DETACHED: &str = include_str!("fixtures/pgp-0.22.1/detached.asc");
    const CLEARTEXT: &str = include_str!("fixtures/pgp-0.22.1/cleartext.asc");
    const FINGERPRINT: &str = "19C0515801C435CABBDAE3E577BBDC80DE437119";
    let mut payload: &[u8] = b"\xf0\0legacy package header\n\r\n";

    let info = PublicKeyInfo::from_armored(PUBLIC_KEY).expect("read legacy certificate metadata");
    assert_eq!(info.algo, "RSA");
    assert_eq!(info.keysize, 2048);
    assert_eq!(info.keyid, "77BBDC80DE437119");
    assert_eq!(
        info.fingerprint,
        "19C0 5158 01C4 35CA BBDA E3E5 77BB DC80 DE43 7119"
    );
    assert_eq!(
        info.userid,
        "OBSR test signing key <signer@example.invalid>"
    );
    assert_eq!(info.expires, None);

    verify_armored_detached(&mut payload, DETACHED, PUBLIC_KEY, FINGERPRINT)
        .expect("verify legacy detached signature");
    let (key, _) = SignedPublicKey::from_string(PUBLIC_KEY).expect("parse legacy certificate");
    let (message, _) =
        CleartextSignedMessage::from_string(CLEARTEXT).expect("parse legacy cleartext message");
    message
        .verify(&key)
        .expect("verify legacy cleartext signature");
    assert_eq!(
        message.signed_text(),
        "Legacy repository metadata\r\n- package list\r\nversion: 1\r\n"
    );
}

#[tokio::test]
async fn apk_v2_signs_the_precomputed_digest_and_exports_a_truncated_signature_member() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Binary, Some(CREATED))
        .await
        .expect("resolve signing key");
    let fingerprint = prepared.fingerprint();
    let key = ApkPublicKey::from_armored(prepared.armored_public_key(), fingerprint)
        .expect("derive APK signing identity");
    assert_eq!(key.key_name(), "signer@example.invalid-6553f100.rsa.pub");
    let pem = key.to_pem().expect("export SPKI PEM");
    let rsa = PublicKey::from_public_key_pem(&pem).expect("parse SPKI PEM independently");
    let digest = Sha256::digest(b"compressed member").into();
    let signature = client
        .sign_apk_v2_digest("Example", &prepared, ApkV2Purpose::Package, digest)
        .await
        .expect("sign package digest");
    assert_eq!(signature.len(), rsa.size());
    rsa.verify(
        Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
        &digest,
        &signature,
    )
    .expect("verify the original digest with the exported key");
    key.verify(&digest, &signature)
        .expect("verify raw signature");
    assert!(key.verify(&[0; 32], &signature).is_err());
    assert!(key.verify(&digest, &signature[1..]).is_err());
    assert!(ApkPublicKey::from_armored(prepared.armored_public_key(), "0000").is_err());

    let index_signature = client
        .sign_apk_v2_digest("Example", &prepared, ApkV2Purpose::Index, digest)
        .await
        .expect("sign index digest");
    let mut member = key.signature_member(&signature).expect("encode APK member");
    assert_eq!(
        member,
        key.signature_member(&index_signature)
            .expect("encode retry"),
    );
    member.extend_from_slice(b"next member");
    let mut gzip = GzDecoder::new(member.as_slice());
    let mut uncompressed = Vec::new();
    gzip.read_to_end(&mut uncompressed)
        .expect("decode one member");
    assert_eq!(gzip.into_inner(), b"next member");
    assert_eq!(uncompressed.len(), 1024, "no tar end-of-archive blocks");
    assert_eq!(&uncompressed[257..265], b"ustar\x0000");
    assert!(
        uncompressed[512 + signature.len()..]
            .iter()
            .all(|&b| b == 0)
    );
    let mut tar = tar::Archive::new(uncompressed.as_slice());
    let mut entries = tar.entries().expect("parse tar member");
    let mut entry = entries.next().expect("one entry").expect("valid entry");
    assert_eq!(
        entry.path_bytes().as_ref(),
        b".SIGN.RSA256.signer@example.invalid-6553f100.rsa.pub",
    );
    assert!(entry.header().entry_type().is_file());
    let mut actual_signature = Vec::new();
    entry
        .read_to_end(&mut actual_signature)
        .expect("read signature");
    assert_eq!(actual_signature, signature);
}

#[tokio::test]
async fn apk_v2_rejects_unsigned_purpose_stale_keys_and_unverifiable_signer_responses() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Binary, None)
        .await
        .expect("resolve signing key");
    let digest = [1; 32];
    let unspecified = client
        .sign_apk_v2_digest("Example", &prepared, ApkV2Purpose::Unspecified, digest)
        .await
        .expect_err("reject unspecified purpose");
    assert_eq!(unspecified.code(), Code::InvalidArgument);

    for (fault, code) in [
        (Fault::MissingKey, Code::FailedPrecondition),
        (Fault::BackendError, Code::Internal),
        (Fault::BadSignature, Code::DataLoss),
    ] {
        signer.set_fault(fault);
        let error = client
            .sign_apk_v2_digest("Example", &prepared, ApkV2Purpose::Package, digest)
            .await
            .expect_err("reject unsafe signing result");
        assert_eq!(error.code(), code, "fault {fault:?}");
    }
}

struct Chunks<'data> {
    data: &'data [u8],
    state: usize,
    max: usize,
}

impl<'data> Chunks<'data> {
    fn new(data: &'data [u8], max: usize) -> Self {
        Self {
            data,
            state: 1,
            max,
        }
    }
}

impl Read for Chunks<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.state = self
            .state
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        let n = buffer.len().min(1 + self.state % self.max);
        self.data.read(&mut buffer[..n])
    }
}

#[tokio::test]
async fn streamed_detached_is_byte_compatible_and_requires_the_source_and_pinned_key() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Binary, Some(CREATED))
        .await
        .expect("prepare");
    let header = b"\xf0\0example\n\r\n\0 \t\ra line with more than one chunk";
    let legacy = prepared
        .clone()
        .digest(header)
        .expect("digest slice")
        .sign(&client)
        .await
        .expect("sign slice");
    let binary = legacy.to_binary().expect("binary signature");
    let armored = legacy.to_armored().expect("armored signature");
    let public_key = signer.public_key();
    let fingerprint = prepared.fingerprint();

    for maximum in [1, 17] {
        let signed = prepared
            .clone()
            .digest_reader(&mut Chunks::new(header, maximum))
            .expect("digest chunked source")
            .sign(&client)
            .await
            .expect("sign streamed digest");
        assert_eq!(signed.to_binary().expect("encode binary"), binary);
        assert_eq!(signed.to_armored().expect("encode armor"), armored);

        verify_binary_detached(
            &mut Chunks::new(header, maximum),
            &binary,
            public_key,
            fingerprint,
        )
        .expect("verify binary signature independently");
        verify_armored_detached(
            &mut Chunks::new(header, maximum),
            &armored,
            public_key,
            fingerprint,
        )
        .expect("verify armored signature independently");
    }

    for (source, signature, expected) in [
        (&header[..header.len() - 1], binary.as_slice(), fingerprint),
        (
            header.as_slice(),
            binary.as_slice(),
            "0000000000000000000000000000000000000000",
        ),
        (header.as_slice(), &binary[..binary.len() - 1], fingerprint),
    ] {
        assert_eq!(
            verify_binary_detached(&mut Chunks::new(source, 3), signature, public_key, expected)
                .expect_err("reject source, key or signature mismatch")
                .code(),
            Code::DataLoss
        );
    }
    let mut appended = binary.clone();
    appended.extend(&binary);
    assert_eq!(
        verify_binary_detached(&mut header.as_slice(), &appended, public_key, fingerprint)
            .expect_err("reject a second signature packet")
            .code(),
        Code::DataLoss
    );

    struct BrokenSource;
    impl Read for BrokenSource {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected source read error"))
        }
    }
    assert_eq!(
        verify_binary_detached(&mut BrokenSource, &binary, public_key, fingerprint)
            .expect_err("distinguish read error from invalid signature")
            .code(),
        Code::Internal
    );
}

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
async fn streamed_cleartext_matches_legacy_armor_and_rechecks_raw_input() {
    let signer = TestSigner::new().await.expect("start test signer");
    let client = signer.client();
    let prepared = client
        .prepare("Example", SignatureType::Text, Some(CREATED))
        .await
        .expect("prepare");
    let raw = "- item \t \r\n-😀 \t  \t tail\r \t\n- \rfinal\t  ";
    let normalized = "- item \t \r\n-😀 \t  \t tail\n \t\n- \nfinal\t  ";
    let canonical = "- item\r\n-😀 \t  \t tail\r\n\r\n-\r\nfinal";

    let mut canonical_reader = canonical.as_bytes();
    let expected = prepared
        .clone()
        .digest_text(canonical)
        .expect("digest canonical bytes as legacy text")
        .sign(&client)
        .await
        .expect("sign canonical bytes");
    let expected_binary = expected.to_binary().expect("legacy packet");
    let expected_packet =
        DetachedSignature::from_bytes(expected_binary.as_slice()).expect("parse legacy packet");
    expected_packet
        .signature
        .verify(expected.public_key(), &mut canonical_reader)
        .expect("verify legacy packet");
    let expected_armor =
        CleartextSignedMessage::new_many(normalized, |_| Ok(vec![expected_packet.signature]))
            .expect("legacy framing")
            .to_armored_string(Default::default())
            .expect("legacy armor");

    for maximum in [1, 13] {
        let signed = prepared
            .clone()
            .digest_cleartext_reader(&mut Chunks::new(raw.as_bytes(), maximum))
            .expect("digest streamed UTF-8")
            .sign(&client)
            .await
            .expect("sign streamed digest");
        assert_eq!(
            signed.to_binary().expect("encode signature"),
            expected_binary
        );

        let mut armored = Vec::new();
        signed
            .write_cleartext(&mut Chunks::new(raw.as_bytes(), maximum), &mut armored)
            .expect("stream original cleartext");
        assert_eq!(armored, expected_armor.as_bytes());
        let (parsed, _) = CleartextSignedMessage::from_armor(armored.as_slice())
            .expect("independently parse armor");
        assert_eq!(parsed.signed_text(), canonical);
        parsed
            .verify(signed.public_key())
            .expect("independently verify cleartext");

        for altered in [normalized, &raw[..raw.len() - 1], "- other body"] {
            let mut rejected = Vec::new();
            assert_eq!(
                signed
                    .write_cleartext(&mut Chunks::new(altered.as_bytes(), maximum), &mut rejected)
                    .expect_err("reject mutated raw content")
                    .code(),
                Code::InvalidArgument
            );
            assert!(!rejected.ends_with(b"-----END PGP SIGNATURE-----\n"));
        }
    }

    assert_eq!(
        prepared
            .digest_cleartext_reader(&mut Chunks::new(b"text\n\xf0\x9f", 1))
            .expect_err("reject incomplete UTF-8 at EOF")
            .code(),
        Code::InvalidArgument
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "run explicitly to compare process peak RSS at 16 and 256 MiB"]
async fn streaming_peak_rss_is_independent_of_input_size() {
    const SIZE_ENV: &str = "OBSR_OPENPGP_RSS_MIB";
    const RSS_PREFIX: &str = "OBSR_OPENPGP_RSS_KIB=";
    if let Ok(size) = std::env::var(SIZE_ENV) {
        let bytes = size.parse::<u64>().expect("size in MiB") * 1024 * 1024;
        let signer = TestSigner::new().await.expect("start test signer");
        let client = signer.client();
        let binary = client
            .prepare("Example", SignatureType::Binary, Some(CREATED))
            .await
            .expect("prepare binary");
        let text = client
            .prepare("Example", SignatureType::Text, Some(CREATED))
            .await
            .expect("prepare cleartext");
        let (binary, text) = tokio::try_join!(
            tokio::task::spawn_blocking(
                move || binary.digest_reader(&mut io::repeat(0xf0).take(bytes))
            ),
            tokio::task::spawn_blocking(
                move || text.digest_cleartext_reader(&mut io::repeat(b' ').take(bytes))
            ),
        )
        .expect("join digest workers");
        let (binary, text) = tokio::try_join!(
            binary.expect("binary digest").sign(&client),
            text.expect("cleartext digest").sign(&client),
        )
        .expect("sign both digests");
        tokio::try_join!(
            tokio::task::spawn_blocking(move || {
                let packet = binary.to_binary().expect("serialize signature");
                obsr_storage_client::sign::openpgp::verify_binary_detached_with_key(
                    &mut io::repeat(0xf0).take(bytes),
                    &packet,
                    binary.public_key(),
                )
                .expect("verify streamed binary");
            }),
            tokio::task::spawn_blocking(move || {
                text.write_cleartext(&mut io::repeat(b' ').take(bytes), &mut io::sink())
                    .expect("stream a single whitespace run longer than the buffer");
            }),
        )
        .expect("join verification and output workers");
        let status = std::fs::read_to_string("/proc/self/status").expect("read process status");
        let peak = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.split_whitespace().next())
            .expect("peak RSS");
        println!("{RSS_PREFIX}{peak}");
        return;
    }

    let peaks = [16, 256].map(|size| {
        let result = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--ignored",
                "--exact",
                "streaming_peak_rss_is_independent_of_input_size",
                "--nocapture",
            ])
            .env(SIZE_ENV, size.to_string())
            .output()
            .expect("measure RSS in a separate process");
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success(),
            "{size} MiB child failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&result.stderr),
        );
        stdout
            .split_whitespace()
            .find_map(|part| part.strip_prefix(RSS_PREFIX))
            .expect("child produced peak RSS")
            .parse::<u64>()
            .expect("peak RSS in KiB")
    });
    let [small, large] = peaks;
    println!("peak RSS: {small} KiB (16 MiB) → {large} KiB (256 MiB)");
    assert!(
        large <= small + 16 * 1024,
        "peak RSS grew with input size: {small} KiB (16 MiB) → {large} KiB (256 MiB)"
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
