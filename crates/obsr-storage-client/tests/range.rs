use obsr_storage_client::v1::{
    ByteRange, ContentRange, ParseRangeError, decode_repr_digest, encode_repr_digest,
};

#[test]
fn resolves_closed_open_and_suffix_ranges_without_wrapping() {
    for (header, length, start, end) in [
        ("bytes=0-9", 100, 0, 9),
        ("bytes=10-", 100, 10, 99),
        ("bytes=-5", 100, 95, 99),
        ("bytes=-200", 100, 0, 99),
        ("bytes=90-1000", 100, 90, 99),
        ("bytes=0-18446744073709551616", 100, 0, 99),
        ("bytes=-18446744073709551616", 100, 0, 99),
        ("Bytes=1-2", 3, 1, 2),
    ] {
        let range: ByteRange = header.parse().expect("parse byte range");
        assert_eq!(
            range.resolve(length).expect("resolve byte range"),
            start..=end,
            "{header}"
        );
    }
    for (header, length) in [
        ("bytes=1-", 1),
        ("bytes=-0", 2),
        ("bytes=0-", 0),
        ("bytes=18446744073709551616-", u64::MAX),
    ] {
        assert!(
            header
                .parse::<ByteRange>()
                .expect("parse byte range")
                .resolve(length)
                .is_err(),
            "{header}"
        );
    }
}

#[test]
fn distinguishes_multipart_unsupported_and_malformed_ranges() {
    assert_eq!(
        "bytes=0-9, 20-29".parse::<ByteRange>(),
        Err(ParseRangeError::MultipleRanges)
    );
    assert_eq!(
        "words=0-9".parse::<ByteRange>(),
        Err(ParseRangeError::UnsupportedUnit)
    );
    for header in [
        "bytes=-",
        "bytes=4-3",
        "bytes=+1-",
        "bytes=1 -2",
        "bytes=1-2-3",
    ] {
        assert_eq!(
            header.parse::<ByteRange>(),
            Err(ParseRangeError::InvalidRange),
            "{header}"
        );
    }
}

#[test]
fn only_parses_consistent_content_ranges_with_known_length() {
    for (header, range) in [
        (
            "bytes 1-2/3",
            ContentRange::Satisfied {
                start: 1,
                end: 2,
                complete_length: 3,
            },
        ),
        (
            "bytes */0",
            ContentRange::Unsatisfied { complete_length: 0 },
        ),
        (
            "bytes */18446744073709551615",
            ContentRange::Unsatisfied {
                complete_length: u64::MAX,
            },
        ),
    ] {
        assert_eq!(header.parse::<ContentRange>(), Ok(range));
        assert_eq!(range.to_string(), header);
    }
    for header in [
        "bytes 0-3/3",
        "bytes 1-0/3",
        "bytes 0-0/*",
        "bytes */+3",
        "bytes */18446744073709551616",
    ] {
        assert!(header.parse::<ContentRange>().is_err(), "{header}");
    }
}

#[test]
fn digest_uses_standard_base64_of_raw_bytes_and_exactly_256_bits() {
    let digest = [255; 32];
    let header = "sha-256=://////////////////////////////////////////8=:";
    assert_eq!(encode_repr_digest(&digest), header);
    assert_eq!(decode_repr_digest(header), Ok(digest));
    for invalid in [
        "sha-256=:Zg==:",
        "sha-256=://////////////////////////////////////////8:",
        "sha-256=:__________________________________________8=:",
        "sha-512=://////////////////////////////////////////8=:",
        "sha-256=://////////////////////////////////////////8=:, foo=:Zg==:",
    ] {
        assert!(decode_repr_digest(invalid).is_err(), "{invalid}");
    }
}

#[cfg(feature = "server")]
mod server {
    use axum::body::{Body, to_bytes};
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    use axum::response::IntoResponse;
    use obsr_model::types::{Md5, Sha256};
    use obsr_storage_client::server::response::{BlobRead, ReadMethod, ReadSelection};
    use obsr_storage_client::v1::ErrorBody;

    const ETAG: &str = "\"5d41402abc4b2a76b9719d911017c592\"";
    const DIGEST: &str = "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:";

    fn md5() -> Md5 {
        ETAG.trim_matches('"').parse().expect("MD5")
    }

    fn sha256() -> Sha256 {
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
            .parse()
            .expect("SHA-256")
    }

    #[tokio::test]
    async fn matching_if_range_get_returns_only_selected_interval_and_no_full_digest() {
        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, HeaderValue::from_static("bytes=-2"));
        headers.insert(header::IF_RANGE, HeaderValue::from_static(ETAG));
        let read = BlobRead::new(ReadMethod::Get, &headers, 5, &md5(), Some(&sha256()))
            .expect("valid range");
        let ReadSelection::Body { offset, length } = read.selection() else {
            panic!("GET must select a body");
        };
        let response =
            read.into_response(Body::from(&b"hello"[offset as usize..][..length as usize]));
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "2");
        assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 3-4/5");
        assert_eq!(response.headers()[header::ETAG], ETAG);
        assert!(!response.headers().contains_key("repr-digest"));
        let body = to_bytes(response.into_body(), 5)
            .await
            .expect("partial body");
        assert_eq!(body.as_ref(), b"lo");
    }

    #[test]
    fn stale_weak_or_duplicate_if_range_and_multipart_get_return_full_metadata() {
        for (range, validator, repeat) in [
            (
                "bytes=500-",
                Some("\"00000000000000000000000000000000\""),
                false,
            ),
            (
                "bytes=-2",
                Some("W/\"5d41402abc4b2a76b9719d911017c592\""),
                false,
            ),
            ("bytes=0-0,4-4", None, false),
            ("bytes=0-0", None, true),
            ("bytes=-2", Some(ETAG), true),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RANGE, HeaderValue::from_static(range));
            if let Some(validator) = validator {
                headers.insert(header::IF_RANGE, HeaderValue::from_static(validator));
                if repeat {
                    headers.append(header::IF_RANGE, HeaderValue::from_static(validator));
                }
            } else if repeat {
                headers.append(header::RANGE, HeaderValue::from_static("bytes=4-4"));
            }
            let read = BlobRead::new(ReadMethod::Get, &headers, 5, &md5(), Some(&sha256()))
                .expect("full GET");
            assert_eq!(
                read.selection(),
                ReadSelection::Body {
                    offset: 0,
                    length: 5
                }
            );
            let response = read.into_response(Body::from("hello"));
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_LENGTH], "5");
            assert_eq!(response.headers()[header::ACCEPT_RANGES], "bytes");
            assert_eq!(response.headers()["repr-digest"], DIGEST);
            assert!(!response.headers().contains_key(header::CONTENT_RANGE));
        }
    }

    #[tokio::test]
    async fn unsatisfiable_range_returns_json_and_current_length() {
        let mut headers = HeaderMap::new();
        headers.insert(header::RANGE, HeaderValue::from_static("bytes=5-"));
        let response = BlobRead::new(ReadMethod::Get, &headers, 5, &md5(), None)
            .expect_err("range starts past last byte")
            .into_response();
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes */5");
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("range error body");
        let error: ErrorBody = serde_json::from_slice(&body).expect("v1 JSON error");
        assert_eq!(error.error, "range_not_satisfiable");
    }

    #[tokio::test]
    async fn head_has_full_worker_metadata_without_a_body() {
        let read = BlobRead::new(
            ReadMethod::Head,
            &HeaderMap::new(),
            5,
            &md5(),
            Some(&sha256()),
        )
        .expect("valid HEAD");
        assert_eq!(read.selection(), ReadSelection::Head);
        let response = read.into_response(Body::from("hello"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "5");
        assert_eq!(response.headers()[header::ETAG], ETAG);
        assert_eq!(response.headers()["repr-digest"], DIGEST);
        assert!(
            to_bytes(response.into_body(), 5)
                .await
                .expect("HEAD body")
                .is_empty()
        );
    }
}
