use aws_lc_rs::hmac::{self, HMAC_SHA256, Key};
use axum::http::{HeaderMap, HeaderName, header};
use url::Url;

use super::seal;

const TOKEN_HEADER: HeaderName = HeaderName::from_static("x-csrf-token");
const DOMAIN: &[u8] = b"obsr-ui-csrf-v1";

pub(super) fn token(secret: &[u8], hash: &[u8; 32]) -> String {
    let tag = hmac::sign(&Key::new(HMAC_SHA256, secret), &message(hash));
    seal::encode(tag.as_ref())
}

pub(super) fn verify(headers: &HeaderMap, secret: &[u8], hash: &[u8; 32]) -> bool {
    let mut tokens = headers.get_all(TOKEN_HEADER).iter();
    let Some(value) = tokens.next() else {
        return false;
    };
    if tokens.next().is_some() {
        return false;
    }
    let Some(tag) = value.to_str().ok().and_then(seal::token_bytes) else {
        return false;
    };
    hmac::verify(&Key::new(HMAC_SHA256, secret), &message(hash), &tag).is_ok()
}

fn message(hash: &[u8; 32]) -> [u8; DOMAIN.len() + 32] {
    let mut data = [0; DOMAIN.len() + 32];
    data[..DOMAIN.len()].copy_from_slice(DOMAIN);
    data[DOMAIN.len()..].copy_from_slice(hash);
    data
}

/// Reject cross-site fetch metadata and, if present, require a same-origin Origin.
pub(super) fn same_origin(headers: &HeaderMap, ui: &Url) -> bool {
    if headers
        .get_all("sec-fetch-site")
        .iter()
        .any(|value| !matches!(value.as_bytes(), b"same-origin" | b"same-site" | b"none"))
    {
        return false;
    }

    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        return false;
    }

    let Ok(origin) = origin.to_str() else {
        return false;
    };
    let Some((_, authority)) = origin.split_once("://") else {
        return false;
    };
    // An Origin is an origin serialization, not a URL with credentials or a path.
    if authority.contains(['/', '\\', '?', '#', '@'])
        || origin.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return false;
    }
    Url::parse(origin).is_ok_and(|origin| {
        origin.scheme() == ui.scheme()
            && origin.host_str() == ui.host_str()
            && origin.port_or_known_default() == ui.port_or_known_default()
    })
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn verifies_only_one_token_bound_to_the_current_session() {
        let secret = [1; 32];
        let hash = [2; 32];
        let mut headers = HeaderMap::new();
        assert!(!verify(&headers, &secret, &hash));
        let generated = token(&secret, &hash);
        assert_eq!(generated, "OKQzxBlQctDl8YMIMLrZ8QxyWQd5j6jyCD3qm1JhWRU");
        let token = HeaderValue::try_from(generated).expect("token header");
        headers.insert(TOKEN_HEADER, token.clone());
        assert!(verify(&headers, &secret, &hash));
        assert!(!verify(&headers, &secret, &[3; 32]));
        assert!(!verify(&headers, &[4; 32], &hash));
        headers.append(TOKEN_HEADER, token);
        assert!(!verify(&headers, &secret, &hash));
    }

    #[test]
    fn allows_absent_metadata_but_enforces_origins_when_present() {
        let ui = Url::parse("https://build.example.test/").expect("UI URL");
        let mut headers = HeaderMap::new();
        assert!(same_origin(&headers, &ui));
        for (origin, accepted) in [
            ("https://build.example.test", true),
            ("https://build.example.test:443", true),
            ("http://build.example.test", false),
            ("https://build.example.test:8443", false),
            ("https://api.example.test", false),
            ("https://build.example.test/path", false),
            ("null", false),
        ] {
            headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
            assert_eq!(same_origin(&headers, &ui), accepted, "{origin}");
        }
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://build.example.test"),
        );
        assert!(same_origin(&headers, &ui));
        headers.append(
            header::ORIGIN,
            HeaderValue::from_static("https://api.example.test"),
        );
        assert!(!same_origin(&headers, &ui));
    }

    #[test]
    fn cross_site_is_rejected_without_origin_and_overrides_matching_origin() {
        let ui = Url::parse("https://build.example.test/").expect("UI URL");
        let mut headers = HeaderMap::new();
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(same_origin(&headers, &ui));
        headers.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!same_origin(&headers, &ui));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://build.example.test"),
        );
        assert!(!same_origin(&headers, &ui));
    }
}
