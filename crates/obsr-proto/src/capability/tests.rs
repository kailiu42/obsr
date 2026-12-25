use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ed25519_dalek::Signer as _;
use prost::Message as _;

use super::{
    AccessDenied, CapabilityKeyring, CapabilitySigner, CapabilityToken, IssueError, KeyError,
    MalformedCapability, StorageAccess, VerifyError,
};
use crate::worker::v1::{BinaryGrant, CacheGrant, CapabilityClaims, LayerGrant, SourceGrant};

const KID: &str = "vector";
const NEXT_KID: &str = "next";
const NOW: u64 = 1_700_000_000;
const SOURCE_MD5: &str = "0123456789abcdef0123456789abcdef";
const SEED: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const PUBLIC_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=
-----END PUBLIC KEY-----
";
const NEXT_PUBLIC_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcSZR9FC6BbY4mLme9fe6RWMujiUn9/cVzWcexAJMxR4=
-----END PUBLIC KEY-----
";

// The protobuf bytes were constructed from the field tags and signed with OpenSSL.
const TOKEN: &str = concat!(
    "obsrcap.v1.vector.",
    "CCoQAxgJIgh3b3JrZXItNyiA4s-qBjC84s-qBjoyCglEZW1vOkNvcmUSA3BrZxog",
    "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWZCHQoJRGVtbzpDb3JlEghz",
    "dGFuZGFyZBoGeDg2XzY0.",
    "vRNhuI8Q1x19aqlV6H4bhrw-gKzu9u7rXfw9sjwjB-x49iLbGFaJO_xasIZX_rHim",
    "LzlqW4YRglG8aTdVpuaCA",
);

fn claims() -> CapabilityClaims {
    CapabilityClaims {
        job_id: 42,
        attempt: 3,
        lease_id: 9,
        worker_id: "worker-7".into(),
        issued_at: NOW,
        not_after: NOW + 60,
        sources: vec![SourceGrant {
            project: "Demo:Core".into(),
            package: "pkg".into(),
            srcmd5: SOURCE_MD5.into(),
        }],
        binaries: vec![BinaryGrant {
            project: "Demo:Core".into(),
            repository: "standard".into(),
            arch: "x86_64".into(),
        }],
        project_boot_capable: false,
        layers: Vec::new(),
        caches: Vec::new(),
    }
}

fn private_pem(seed: &[u8; 32]) -> String {
    // RFC 8410 Ed25519 PKCS#8 header for a 32-byte seed.
    let mut der = [0; 48];
    der[..16].copy_from_slice(b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20");
    der[16..].copy_from_slice(seed);
    let body = STANDARD.encode(der);
    format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
}

fn signer() -> CapabilitySigner {
    CapabilitySigner::from_pkcs8_pem(KID, &private_pem(&SEED)).expect("fixture signing key")
}

fn keyring() -> CapabilityKeyring {
    CapabilityKeyring::from_pem_entries([(KID, PUBLIC_PEM)]).expect("fixture public key")
}

// Signs wire values directly so malformed claims reach the verifier independently
// of the issuer's validation.
fn sign_encoded(signer: &CapabilitySigner, claims: &str) -> String {
    let signed = format!("obsrcap.v1.{}.{claims}", signer.kid);
    let signature = signer.key.sign(signed.as_bytes());
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn sign_unchecked(signer: &CapabilitySigner, claims: &CapabilityClaims) -> String {
    sign_encoded(signer, &URL_SAFE_NO_PAD.encode(claims.encode_to_vec()))
}

#[test]
fn fixed_vector_is_issued_and_verified() {
    let token = signer().issue(&claims()).expect("issue fixture");
    assert!(token.as_str() == TOKEN, "the v1 wire vector changed");
    let verified = keyring().verify(TOKEN, NOW).expect("verify fixed vector");
    assert_eq!(verified.worker_id(), "worker-7");
    assert_eq!(verified.not_after(), claims().not_after);
    assert_eq!(verified.ensure_lease(42, 3, 9), Ok(()));
    assert!(
        !verified.project_boot_capable(),
        "old tokens omit the grant"
    );
}

#[test]
fn project_boot_grant_is_signed_and_does_not_expand_storage_scope() {
    let claims = CapabilityClaims {
        project_boot_capable: true,
        ..claims()
    };
    let token = signer().issue(&claims).expect("issue ProjectBoot grant");
    let verified = keyring()
        .verify(token.as_str(), NOW)
        .expect("verify ProjectBoot grant");
    assert!(verified.project_boot_capable());
    assert_eq!(verified.ensure_lease(42, 3, 10), Err(AccessDenied));
    assert_eq!(
        verified.authorize(&StorageAccess::WriteIncoming {
            job_id: 42,
            attempt: 4,
        }),
        Err(AccessDenied)
    );
}

#[test]
fn yocto_grants_are_exact_and_legacy_grants_do_not_imply_access() {
    let claims = CapabilityClaims {
        layers: vec![LayerGrant {
            project: "Demo:Core".into(),
            snapshot_id: 17,
        }],
        caches: vec![
            CacheGrant {
                domain: 1,
                read: true,
                write: false,
            },
            CacheGrant {
                domain: 2,
                read: false,
                write: true,
            },
        ],
        ..claims()
    };
    let token = signer().issue(&claims).expect("issue Yocto grants");
    let keys = keyring();
    let legacy = keys.verify(TOKEN, NOW).expect("verify old token");
    let current = keys.verify(token.as_str(), NOW).expect("verify new token");
    for (access, allowed) in [
        (
            StorageAccess::ReadLayer {
                project: "Demo:Core",
                snapshot_id: 17,
            },
            true,
        ),
        (
            StorageAccess::ReadLayer {
                project: "Other:Core",
                snapshot_id: 17,
            },
            false,
        ),
        (
            StorageAccess::ReadLayer {
                project: "Demo:Core",
                snapshot_id: 18,
            },
            false,
        ),
        (StorageAccess::ReadCache { domain: 1 }, true),
        (StorageAccess::WriteCache { domain: 1 }, false),
        (StorageAccess::ReadCache { domain: 2 }, false),
        (StorageAccess::WriteCache { domain: 2 }, true),
        (StorageAccess::ReadCache { domain: 3 }, false),
        (StorageAccess::WriteCache { domain: 3 }, false),
    ] {
        assert_eq!(legacy.authorize(&access), Err(AccessDenied), "{access:?}");
        assert_eq!(current.authorize(&access).is_ok(), allowed, "{access:?}");
    }
    let old_access = StorageAccess::ReadSource {
        project: "Demo:Core",
        package: "pkg",
        srcmd5: SOURCE_MD5,
    };
    assert_eq!(legacy.authorize(&old_access), Ok(()));
    assert_eq!(current.authorize(&old_access), Ok(()));
}

#[test]
fn opaque_wrapper_does_not_require_v1_envelope() {
    let wire = "obsrcap.v2.Opaque-token_01";
    let token = CapabilityToken::try_from(wire.to_owned()).expect("transport-safe fixture");
    assert_eq!(token.as_str(), wire);
}

#[test]
fn opaque_wrapper_rejects_nonconforming_wire_values() {
    for (kind, wire) in [
        ("empty", ""),
        ("wrong prefix", "notcap.v1.test"),
        ("missing prefix separator", "obsrcap-v1.test"),
        ("carriage return", "obsrcap.v1.test\r"),
        ("line feed", "obsrcap.v1.test\n"),
        ("tab", "obsrcap.v1.test\t"),
        ("space", "obsrcap.v1.test value"),
        ("non-ASCII", "obsrcap.v1.tést"),
        ("padding", "obsrcap.v1.test="),
    ] {
        assert_eq!(
            CapabilityToken::try_from(wire.to_owned()),
            Err(MalformedCapability),
            "{kind}",
        );
    }
}

#[test]
fn rejects_tampering_and_unknown_keys() {
    let keyring = CapabilityKeyring::from_pem_entries([
        (KID, PUBLIC_PEM),
        (NEXT_KID, NEXT_PUBLIC_PEM),
        ("alias", PUBLIC_PEM),
    ])
    .expect("fixture keyring");
    let tampered_claims = TOKEN.replacen(".CCoQ", ".CCsQ", 1);
    let tampered_signature = TOKEN.replacen(".vRNhu", ".wRNhu", 1);
    let known_kid = TOKEN.replacen(".vector.", ".next.", 1);
    // Renaming the kid must invalidate the signature even if the key is unchanged.
    let same_key_kid = TOKEN.replacen(".vector.", ".alias.", 1);
    for (kind, token) in [
        ("claims", tampered_claims),
        ("signature", tampered_signature),
        ("key ID", known_kid),
        ("key ID alias", same_key_kid),
    ] {
        assert_eq!(
            keyring.verify(&token, NOW).err(),
            Some(VerifyError::InvalidSignature),
            "{kind}",
        );
    }
    let unknown = TOKEN.replacen(".vector.", ".unknown.", 1);
    assert_eq!(
        keyring.verify(&unknown, NOW).err(),
        Some(VerifyError::UnknownKeyId),
    );
}

#[test]
fn rejects_malformed_envelopes() {
    let keyring = keyring();
    let (signed, signature) = TOKEN.rsplit_once('.').expect("fixture signature separator");
    let noncanonical_end = signature.strip_suffix('A').expect("fixture signature tail");
    for (kind, token) in [
        ("prefix", TOKEN.replacen("obsrcap", "notcap", 1)),
        ("version", TOKEN.replacen(".v1.", ".v2.", 1)),
        ("missing segment", TOKEN.replacen(".vector", "", 1)),
        (
            "extra segment",
            TOKEN.replacen(".vector.", ".vector.extra.", 1),
        ),
        ("empty key ID", TOKEN.replacen(".vector.", "..", 1)),
        ("invalid key ID", TOKEN.replacen(".vector.", ".vec tor.", 1)),
        ("empty claims", format!("obsrcap.v1.vector..{signature}")),
        ("padded signature", format!("{TOKEN}==")),
        ("short signature", format!("{signed}.AA")),
        (
            "noncanonical signature",
            format!("{signed}.{noncanonical_end}B"),
        ),
    ] {
        assert_eq!(
            keyring.verify(&token, NOW).err(),
            Some(VerifyError::MalformedToken),
            "{kind}",
        );
    }
}

#[test]
fn authenticates_before_decoding_and_requires_canonical_claims() {
    let signer = signer();
    let keyring = keyring();
    let mut wire_claims = claims().encode_to_vec();
    // Unknown protobuf field 9 (varint, value zero); v1 may add grants.
    wire_claims.extend_from_slice(&[0x48, 0]);
    let canonical = URL_SAFE_NO_PAD.encode(wire_claims);
    let noncanonical_end = canonical.strip_suffix('A').expect("zero padding bits");
    assert!(
        keyring
            .verify(&sign_encoded(&signer, &canonical), NOW)
            .is_ok()
    );
    for (kind, encoded) in [
        ("padded claims", format!("{canonical}=")),
        ("noncanonical claims", format!("{noncanonical_end}B")),
        ("non-URL alphabet", "++//".to_owned()),
    ] {
        let token = sign_encoded(&signer, &encoded);
        assert_eq!(
            keyring.verify(&token, NOW).err(),
            Some(VerifyError::MalformedToken),
            "{kind}",
        );
    }

    let invalid_proto = URL_SAFE_NO_PAD.encode([0x08]);
    let signed_invalid = sign_encoded(&signer, &invalid_proto);
    assert_eq!(
        keyring.verify(&signed_invalid, NOW).err(),
        Some(VerifyError::InvalidClaims),
    );
    let (_, fixture_sig) = TOKEN.rsplit_once('.').expect("fixture signature separator");
    let unauthenticated = format!("obsrcap.v1.vector.{invalid_proto}.{fixture_sig}");
    assert_eq!(
        keyring.verify(&unauthenticated, NOW).err(),
        Some(VerifyError::InvalidSignature),
    );
}

#[test]
fn skew_window_is_inclusive_without_wrapping_at_time_limits() {
    let signer = signer();
    let keyring = keyring();
    let verified = keyring.verify(TOKEN, NOW).expect("valid at issuance");
    for (time, expected) in [
        (NOW - 31, Some(VerifyError::NotYetValid)),
        (NOW - 30, None),
        (NOW, None),
        (NOW + 60, None),
        (NOW + 90, None),
        (NOW + 91, Some(VerifyError::Expired)),
    ] {
        assert_eq!(keyring.verify(TOKEN, time).err(), expected, "time {time}");
        assert_eq!(
            verified.is_expired(time),
            expected == Some(VerifyError::Expired),
            "time {time}"
        );
    }

    let mut edge = claims();
    edge.issued_at = 0;
    edge.not_after = 1;
    let token = signer.issue(&edge).expect("issue at Unix epoch");
    assert!(keyring.verify(token.as_str(), 0).is_ok());

    edge.issued_at = u64::MAX - 1;
    edge.not_after = u64::MAX;
    let token = signer.issue(&edge).expect("issue near u64 limit");
    assert!(keyring.verify(token.as_str(), u64::MAX).is_ok());
}

#[test]
fn issuer_and_verifier_enforce_claim_limits() {
    let signer = signer();
    let keyring = keyring();
    let mut boundary = claims();
    boundary.not_after = NOW + 86_400;
    boundary.sources = vec![
        SourceGrant {
            project: "p".into(),
            package: "s".into(),
            srcmd5: "m".into(),
        };
        64
    ];
    boundary.binaries = vec![
        BinaryGrant {
            project: "p".into(),
            repository: "r".into(),
            arch: "a".into(),
        };
        64
    ];
    boundary.layers = vec![
        LayerGrant {
            project: "p".into(),
            snapshot_id: 1,
        };
        64
    ];
    boundary.caches = vec![
        CacheGrant {
            domain: 1,
            read: true,
            write: false,
        };
        64
    ];
    let issued = signer
        .issue(&boundary)
        .expect("issue at TTL and grant limits");
    assert!(keyring.verify(issued.as_str(), NOW).is_ok());

    type ClaimsMutation = fn(&mut CapabilityClaims);
    let invalid_claims: [(&str, ClaimsMutation); 9] = [
        ("zero job", |claims| claims.job_id = 0),
        ("zero attempt", |claims| claims.attempt = 0),
        ("zero lease", |claims| claims.lease_id = 0),
        ("inverted validity window", |claims| {
            claims.not_after = NOW - 1
        }),
        ("TTL above 24h", |claims| claims.not_after += 1),
        ("invalid snapshot", |claims| {
            claims.layers[0].snapshot_id = 0
        }),
        ("invalid domain", |claims| claims.caches[0].domain = 0),
        ("no cache access", |claims| claims.caches[0].read = false),
        ("combined grant count above 256", |claims| {
            claims.caches.push(claims.caches[0]);
        }),
    ];
    for (kind, invalidate) in invalid_claims {
        let mut invalid = boundary.clone();
        invalidate(&mut invalid);
        assert_eq!(
            signer.issue(&invalid).err(),
            Some(IssueError::InvalidClaims),
            "{kind}",
        );
        assert_eq!(
            keyring
                .verify(&sign_unchecked(&signer, &invalid), NOW)
                .err(),
            Some(VerifyError::InvalidClaims),
            "{kind}",
        );
    }
}

#[test]
fn issuer_wrapper_and_verifier_enforce_the_wire_size_limit() {
    let signer = signer();
    let keyring = keyring();
    let mut claims = claims();
    claims.worker_id = "w".repeat(5961);
    let token = signer.issue(&claims).expect("issue at 8192 bytes");
    let token = CapabilityToken::try_from(token.into_string()).expect("wrap signed capability");
    assert_eq!(token.as_str().len(), 8192);
    assert!(keyring.verify(token.as_str(), NOW).is_ok());

    claims.worker_id.push('w');
    assert_eq!(signer.issue(&claims).err(), Some(IssueError::TokenTooLong));
    let oversized = sign_unchecked(&signer, &claims);
    assert_eq!(oversized.len(), 8193);
    assert_eq!(
        keyring.verify(&oversized, NOW).err(),
        Some(VerifyError::TokenTooLong),
    );
    assert_eq!(
        CapabilityToken::try_from(oversized),
        Err(MalformedCapability),
    );
}

#[test]
fn verified_access_requires_exact_grant_tuples() {
    let verified = keyring().verify(TOKEN, NOW).expect("verify fixture");
    for (project, package, srcmd5, expected) in [
        ("Demo:Core", "pkg", SOURCE_MD5, Ok(())),
        ("demo:Core", "pkg", SOURCE_MD5, Err(AccessDenied)),
        ("Demo:Core", "other", SOURCE_MD5, Err(AccessDenied)),
        (
            "Demo:Core",
            "pkg",
            "0123456789abcdef0123456789abcdee",
            Err(AccessDenied),
        ),
        ("Demo:Core", "pkg", "*", Err(AccessDenied)),
    ] {
        assert_eq!(
            verified.authorize(&StorageAccess::ReadSource {
                project,
                package,
                srcmd5,
            }),
            expected,
            "source ({project}, {package}, {srcmd5})",
        );
    }
    for (project, repository, arch, expected) in [
        ("Demo:Core", "standard", "x86_64", Ok(())),
        ("Demo:Other", "standard", "x86_64", Err(AccessDenied)),
        ("Demo:Core", "other", "x86_64", Err(AccessDenied)),
        ("Demo:Core", "standard", "aarch64", Err(AccessDenied)),
    ] {
        assert_eq!(
            verified.authorize(&StorageAccess::ReadBinary {
                project,
                repository,
                arch,
            }),
            expected,
            "binary ({project}, {repository}, {arch})",
        );
    }
    for (job_id, attempt, expected) in [
        (42, 3, Ok(())),
        (43, 3, Err(AccessDenied)),
        (42, 4, Err(AccessDenied)),
    ] {
        assert_eq!(
            verified.authorize(&StorageAccess::WriteIncoming { job_id, attempt }),
            expected,
            "incoming ({job_id}, {attempt})",
        );
        assert_eq!(verified.ensure_job(job_id, attempt), expected);
        assert_eq!(verified.ensure_lease(job_id, attempt, 9), expected);
    }
    assert_eq!(verified.ensure_lease(42, 3, 10), Err(AccessDenied));
}

#[test]
fn rotation_overlaps_then_retires_the_old_key() {
    let mut seed = SEED;
    seed.reverse();
    let next_signer =
        CapabilitySigner::from_pkcs8_pem(NEXT_KID, &private_pem(&seed)).expect("next signing key");
    let next_token = next_signer.issue(&claims()).expect("issue with next key");

    let overlap =
        CapabilityKeyring::from_pem_entries([(KID, PUBLIC_PEM), (NEXT_KID, NEXT_PUBLIC_PEM)])
            .expect("overlapping keys");
    assert!(overlap.verify(TOKEN, NOW).is_ok());
    assert!(overlap.verify(next_token.as_str(), NOW).is_ok());
    let rotated = CapabilityKeyring::from_pem_entries([(NEXT_KID, NEXT_PUBLIC_PEM)])
        .expect("rotated keyring");
    assert_eq!(
        rotated.verify(TOKEN, NOW).err(),
        Some(VerifyError::UnknownKeyId),
    );
    assert!(rotated.verify(next_token.as_str(), NOW).is_ok());
}

#[test]
fn rejects_unusable_key_configuration() {
    for kid in ["", "includes.dot", "non-ascii-\u{e9}"] {
        assert_eq!(
            CapabilitySigner::from_pkcs8_pem(kid, &private_pem(&SEED)).err(),
            Some(KeyError::InvalidKeyId),
        );
        assert_eq!(
            CapabilityKeyring::from_pem_entries([(kid, PUBLIC_PEM)]).err(),
            Some(KeyError::InvalidKeyId),
        );
    }
    assert_eq!(
        CapabilitySigner::from_pkcs8_pem(KID, PUBLIC_PEM).err(),
        Some(KeyError::InvalidPrivateKey),
    );
    assert_eq!(
        CapabilityKeyring::from_pem_entries([(KID, "not PEM")]).err(),
        Some(KeyError::InvalidPublicKey),
    );
    assert_eq!(
        CapabilityKeyring::from_pem_entries([(KID, PUBLIC_PEM), (KID, NEXT_PUBLIC_PEM)]).err(),
        Some(KeyError::DuplicateKeyId),
    );
}

#[test]
fn debug_and_errors_do_not_disclose_bearer_or_pem() {
    let signer = signer();
    let token = signer.issue(&claims()).expect("issue fixture");
    let debug = format!("{token:?}");
    assert!(!debug.contains("obsrcap.v1."));
    assert!(!debug.contains("CCoQAxgJ"));
    assert!(!debug.contains("vRNhuI8Q"));

    let input = "sensitive malformed PEM";
    let err = CapabilitySigner::from_pkcs8_pem(KID, input).expect_err("reject invalid PEM");
    assert!(!format!("{err:?} {err}").contains(input));
    let signer_debug = format!("{signer:?}");
    assert!(!signer_debug.contains(&format!("{SEED:?}")));
    assert!(!signer_debug.contains(&private_pem(&SEED)));
}
