use std::{borrow::Cow, time::Duration};

use axum::http::{HeaderMap, HeaderValue, header};
use cookie::{Cookie, SameSite};
use time::SignedDuration;

use super::seal;

pub(super) const LOGIN: &str = "__Host-obsr_login";
pub(super) const SESSION: &str = "__Host-obsr_session";

/// Returns an error for an invalid or repeated target cookie.
pub(super) fn read<'headers>(
    headers: &'headers HeaderMap,
    name: &str,
) -> Result<Option<&'headers str>, ()> {
    let value = read_raw(headers, name)?;
    if value.is_some_and(|token| seal::token_bytes(token).is_none()) {
        return Err(());
    }
    Ok(value)
}

/// Reads a uniquely named cookie whose format will be validated by the caller.
pub(super) fn read_raw<'headers>(
    headers: &'headers HeaderMap,
    name: &str,
) -> Result<Option<&'headers str>, ()> {
    let mut value = None;
    for line in headers.get_all(header::COOKIE) {
        // Other applications can set cookies on this host. Inspect the name
        // before decoding the value so their cookies cannot break OBSR login.
        for pair in line.as_bytes().split(|&byte| byte == b';') {
            let mut parts = pair.splitn(2, |&byte| byte == b'=');
            let key = parts.next().expect("splitn yields the first segment");
            if key.trim_ascii() != name.as_bytes() {
                continue;
            }
            if value.is_some() {
                return Err(());
            }
            let token = parts.next().ok_or(())?;
            value = Some(std::str::from_utf8(token.trim_ascii()).map_err(|_| ())?);
        }
    }
    Ok(value)
}

/// Sets a login or session cookie using a server-generated base64url token.
pub(super) fn set(headers: &mut HeaderMap, name: &'static str, value: String, max_age: Duration) {
    let mut cookie = build(name, value);
    cookie.set_max_age(SignedDuration::try_from(max_age).unwrap_or(SignedDuration::MAX));
    append(headers, &cookie);
}

pub(super) fn clear(headers: &mut HeaderMap, name: &'static str) {
    let mut cookie = build(name, "");
    cookie.make_removal();
    append(headers, &cookie);
}

fn build(name: &'static str, value: impl Into<Cow<'static, str>>) -> Cookie<'static> {
    Cookie::build((name, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .build()
}

fn append(headers: &mut HeaderMap, cookie: &Cookie<'_>) {
    let mut value = HeaderValue::try_from(cookie.to_string())
        .expect("cookie names and generated tokens are valid header values");
    value.set_sensitive(true);
    headers.append(header::SET_COOKIE, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_cookie_header_and_rejects_duplicate_names() {
        let token = seal::encode(&[1; 32]);
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("other=value"));
        assert_eq!(read(&headers, SESSION), Ok(None));

        let session = format!("{SESSION}={token}");
        headers.append(
            header::COOKIE,
            HeaderValue::try_from(format!("unrelated=x; {session}")).expect("cookie line"),
        );
        assert_eq!(read(&headers, SESSION), Ok(Some(token.as_str())));

        headers.append(
            header::COOKIE,
            HeaderValue::try_from(session).expect("duplicate cookie line"),
        );
        assert_eq!(read(&headers, SESSION), Err(()));
    }

    #[test]
    fn rejects_malformed_tokens_and_duplicates_on_one_line() {
        let token = seal::encode(&[2; 32]);
        let mut headers = HeaderMap::new();
        for value in [
            format!("{SESSION}=bad"),
            format!("{SESSION}={token}; {SESSION}={token}"),
            format!("{SESSION}; {SESSION}={token}"),
            format!("{SESSION}={token}; {SESSION}"),
            format!("{SESSION}=会话"),
        ] {
            headers.insert(
                header::COOKIE,
                HeaderValue::from_bytes(value.as_bytes()).expect("cookie line"),
            );
            assert_eq!(read(&headers, SESSION), Err(()));
        }
    }

    #[test]
    fn ignores_malformed_and_non_ascii_neighbors() {
        let token = seal::encode(&[4; 32]);
        for name in [LOGIN, SESSION] {
            for neighbor in [
                b"nameless".as_slice(),
                b"=empty-name",
                "locale=中文".as_bytes(),
                b"legacy=\xff",
            ] {
                let target = format!("; {name}={token}");
                let line = [neighbor, target.as_bytes()].concat();
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::COOKIE,
                    HeaderValue::from_bytes(&line).expect("Cookie header"),
                );
                assert_eq!(
                    read(&headers, name),
                    Ok(Some(token.as_str())),
                    "{neighbor:?}"
                );
            }
        }
    }

    #[test]
    fn issues_and_removes_host_cookies_without_overwriting_other_cookies() {
        let token = seal::encode(&[3; 32]);
        let mut headers = HeaderMap::new();
        set(
            &mut headers,
            SESSION,
            token.clone(),
            Duration::from_secs(60),
        );
        clear(&mut headers, LOGIN);
        let mut values = headers.get_all(header::SET_COOKIE).iter().map(|value| {
            assert!(value.is_sensitive());
            Cookie::parse(value.to_str().expect("cookie header")).expect("parse Set-Cookie")
        });
        let issued = values.next().expect("session cookie");
        let removed = values.next().expect("login cookie removal");
        assert_eq!((issued.name(), issued.value()), (SESSION, token.as_str()));
        assert_eq!(issued.max_age(), Some(SignedDuration::seconds(60)));
        assert_eq!((removed.name(), removed.value()), (LOGIN, ""));
        assert_eq!(removed.max_age(), Some(SignedDuration::ZERO));
        for cookie in [issued, removed] {
            assert_eq!(cookie.path(), Some("/"));
            assert_eq!(cookie.domain(), None);
            assert_eq!(cookie.secure(), Some(true));
            assert_eq!(cookie.http_only(), Some(true));
            assert_eq!(cookie.same_site(), Some(SameSite::Lax));
        }
    }
}
