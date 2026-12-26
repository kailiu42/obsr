use std::{fmt::Write as _, net::IpAddr};

use serde::Serialize;
use url::{Host, Url};

pub(super) const MAX_BYTES: usize = 64 * 1024;
const MAX_LINES: usize = 200;
const MAX_LINE_BYTES: usize = 1024;
const REDACTED: &str = "<redacted>";

#[derive(Serialize)]
pub(super) struct Log {
    lines: Vec<String>,
    omitted_lines: usize,
    redacted: bool,
    pub(super) truncated: bool,
    window_seconds: u16,
}

pub(super) fn log(raw: &[u8]) -> Log {
    let mut result = Log {
        lines: Vec::new(),
        omitted_lines: 0,
        redacted: false,
        truncated: raw.len() >= MAX_BYTES,
        window_seconds: 600,
    };
    let mut raw = &raw[..raw.len().min(MAX_BYTES)];
    if result.truncated && !raw.ends_with(b"\n") {
        // The server may have cut a value before it became recognizable.
        raw = raw
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(&[], |end| &raw[..=end]);
        result.omitted_lines += 1;
    }
    let mut pem_label = None;
    let mut secret_quote = None;
    let mut length = 0;
    let mut lines = raw.split(|&byte| byte == b'\n').peekable();
    while let Some(bytes) = lines.next() {
        if bytes.is_empty() && lines.peek().is_none() {
            break;
        }
        // Inspect delimiters before UTF-8 validation: a malformed line can still
        // open a private block. Keep the state across invalid/omitted lines.
        let pem = pem_line(bytes, &mut pem_label);
        let continued_secret = secret_quote.is_some_and(|quote| {
            if closing_quote(bytes, quote).is_some() {
                secret_quote = None;
            }
            true
        });
        if pem || continued_secret {
            result.omitted_lines += 1;
            result.redacted = true;
            continue;
        }
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        let Some(line) = std::str::from_utf8(bytes)
            .ok()
            .filter(|line| !line.chars().any(char::is_control))
        else {
            result.omitted_lines += 1;
            result.redacted = true;
            continue;
        };
        let Some(mut safe) = sanitize(line, &mut secret_quote) else {
            result.omitted_lines += 1;
            result.redacted = true;
            continue;
        };
        result.redacted |= safe != line;
        if result.lines.len() == MAX_LINES || length == MAX_BYTES {
            result.omitted_lines += 1;
            result.truncated = true;
            continue;
        }
        // Charge a newline for each retained line, including the last one.
        let limit = MAX_LINE_BYTES.min(MAX_BYTES - length - 1);
        if safe.len() > limit {
            safe.truncate(safe.floor_char_boundary(limit));
            result.truncated = true;
        }
        length += safe.len() + 1;
        result.lines.push(safe);
    }
    result
}

fn pem_line<'a>(bytes: &'a [u8], pem_label: &mut Option<&'a [u8]>) -> bool {
    const MARKER: &[u8] = b"-----";
    let mut sensitive = pem_label.is_some();
    let mut index = 0;
    while index < bytes.len() {
        let rest = &bytes[index..];
        if let Some(after) = rest.strip_prefix(b"-----BEGIN") {
            sensitive = true;
            // An unrecognizable BEGIN is still sensitive through EOF.
            let label = after
                .strip_prefix(b" ")
                .and_then(|rest| {
                    rest.windows(MARKER.len())
                        .position(|window| window == MARKER)
                        .map(|end| &rest[..end])
                })
                .filter(|label| !label.is_empty())
                .unwrap_or_default();
            pem_label.get_or_insert(label);
            index = bytes.len() - after.len();
        } else if let Some(label) = *pem_label
            && !label.is_empty()
            && let Some(after) = rest.strip_prefix(b"-----END ")
            && let Some(after) = after.strip_prefix(label)
            && let Some(after) = after.strip_prefix(MARKER)
        {
            *pem_label = None;
            index = bytes.len() - after.len();
        } else {
            index += 1;
        }
    }
    sensitive
}

fn sanitize(line: &str, secret_quote: &mut Option<u8>) -> Option<String> {
    let mut safe = String::with_capacity(line.len());
    let mut index = 0;
    while index < line.len() {
        let rest = &line[index..];
        let byte = rest.as_bytes()[0];
        if byte.is_ascii_alphabetic()
            && let Some(end) = scheme_end(rest)
        {
            let url_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            sanitize_url(&mut safe, &rest[..url_end], end)?;
            index += url_end;
            continue;
        }
        if byte.is_ascii_alphabetic() || matches!(byte, b'-' | b'_') {
            let key_end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .unwrap_or(rest.len());
            if let Some(kind) = secret_kind(rest[..key_end].trim_start_matches('-')) {
                let after_key = &rest[key_end..];
                let after_quote = after_key.strip_prefix(['"', '\'']).unwrap_or(after_key);
                let separator = after_quote.trim_start();
                let value = match separator.strip_prefix(['=', ':']) {
                    Some(value) => value.trim_start(),
                    None if kind == Secret::Bearer && separator.len() < after_quote.len() => {
                        separator
                    }
                    None => return None,
                };
                if value.is_empty() || value.starts_with([',', ';', '}', ']']) {
                    return None;
                }
                safe.push_str(&rest[..rest.len() - value.len()]);
                safe.push_str(REDACTED);
                let quote = value.as_bytes()[0];
                let quoted_end = if matches!(quote, b'"' | b'\'') {
                    let Some(offset) = closing_quote(&value.as_bytes()[1..], quote) else {
                        *secret_quote = Some(quote);
                        return None;
                    };
                    Some(delimited_end(value, offset + 2)?)
                } else {
                    None
                };
                // These values can be multi-token headers, cookie lists, or
                // unquoted phrases. There is no safe unquoted end delimiter.
                let Some(end) = quoted_end.filter(|_| kind != Secret::Header) else {
                    break;
                };
                index += rest.len() - value.len() + end;
                continue;
            }
        }
        if byte == b'"' || byte == b'\'' {
            let quoted = &rest[1..];
            if quoted.starts_with('/') || quoted.starts_with("~/") {
                let end = quoted_end(rest)?;
                safe.push_str("<path>");
                index += end;
                continue;
            }
        }
        if rest.starts_with("~/") || byte == b'/' {
            safe.push_str("<path>");
            index += path_end(rest);
            continue;
        }
        if byte == b'['
            && let Some(close) = rest.as_bytes()[..rest.len().min(128)]
                .iter()
                .position(|&b| b == b']')
            && let Some(n) = ip_prefix(&rest[1..close])
            && n == close - 1
        {
            safe.push_str("<ip>");
            index += close + 1;
            continue;
        }
        if candidate(byte) {
            let end = rest
                .find(|c: char| !c.is_ascii() || !candidate(c as u8))
                .unwrap_or(rest.len());
            let word = &rest[..end];
            let atom_end = word
                .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '+' | '/'))
                .unwrap_or(word.len());
            if end > MAX_LINE_BYTES && atom_end != end {
                // Oversized compounds with no clear token boundaries are ambiguous.
                return None;
            }
            let core = word.trim_end_matches(['.', ':']);
            // A raw IPv6 token may end in `::`; test before trimming prose punctuation.
            if let Some(ip_end) = ip_prefix(word.split('/').next().unwrap_or_default()) {
                safe.push_str("<ip>");
                index += ip_end;
                continue;
            }
            let email = core.split(['/', ':']).next().unwrap_or_default();
            if looks_like_email(email) {
                safe.push_str("<email>");
                index += email.len();
                continue;
            }
            if looks_like_jwt(core) {
                safe.push_str(REDACTED);
                index += core.len();
                continue;
            }
            // Fall through at embedded punctuation, so `foo:token=x`, `foo:user@host`,
            // and credentials framed by shell/JSON delimiters are not treated as one word.
            if atom_end != 0 && looks_like_secret(&rest[..atom_end]) {
                safe.push_str(REDACTED);
                index += atom_end;
                while line.as_bytes().get(index) == Some(&b'=') {
                    index += 1;
                }
                continue;
            }
            if atom_end != 0 {
                // Leave a slash for the path scanner; a relative path needs no
                // special handling, but over-redacting it is safe.
                let plain = rest[..atom_end].find('/').unwrap_or(atom_end);
                safe.push_str(&rest[..plain]);
                index += plain;
                continue;
            }
        }
        let character = rest.chars().next()?;
        safe.push(character);
        index += character.len_utf8();
    }
    Some(safe)
}

fn path_end(path: &str) -> usize {
    let mut escaped = false;
    for (index, c) in path.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '}' | ',' | ';') {
            return index;
        }
    }
    path.len()
}

#[derive(PartialEq, Eq)]
enum Secret {
    Header,
    Bearer,
    Pair,
}

fn secret_kind(key: &str) -> Option<Secret> {
    let matches = |keys: &[&str]| keys.iter().any(|name| key.eq_ignore_ascii_case(name));
    if matches(&[
        "authorization",
        "cookie",
        "set-cookie",
        "proxy-authorization",
    ]) {
        Some(Secret::Header)
    } else if matches(&["bearer"]) {
        Some(Secret::Bearer)
    } else if [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "credential",
        "private",
    ]
    .iter()
    .any(|name| {
        key.as_bytes()
            .windows(name.len())
            .any(|part| part.eq_ignore_ascii_case(name.as_bytes()))
    }) {
        Some(Secret::Pair)
    } else {
        None
    }
}

fn quoted_end(value: &str) -> Option<usize> {
    let end = closing_quote(&value.as_bytes()[1..], value.as_bytes()[0])? + 2;
    delimited_end(value, end)
}

fn delimited_end(value: &str, end: usize) -> Option<usize> {
    let after = &value[end..];
    (after.is_empty()
        || after
            .starts_with(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '}' | ']' | ')')))
    .then_some(end)
}

fn closing_quote(bytes: &[u8], quote: u8) -> Option<usize> {
    let mut escaped = false;
    for (offset, &byte) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == quote {
            return Some(offset);
        }
    }
    None
}

fn scheme_end(rest: &str) -> Option<usize> {
    let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '-' | '.'))?;
    rest[end..].starts_with("://").then_some(end)
}

fn sanitize_url(out: &mut String, raw: &str, scheme: usize) -> Option<()> {
    let url = Url::parse(raw.trim_end_matches(['"', '\'', ')', '}', ',', ';'])).ok()?;
    out.push_str(&raw[..scheme + 3]);
    match url.host()? {
        Host::Domain(domain) => {
            if domain.split('.').any(looks_like_secret) {
                out.push_str(REDACTED);
            } else {
                out.push_str(domain);
            }
        }
        Host::Ipv4(_) | Host::Ipv6(_) => out.push_str("<ip>"),
    }
    if let Some(port) = url.port() {
        write!(out, ":{port}").ok()?;
    }
    match url.path() {
        "" => (),
        "/" => out.push('/'),
        _ => out.push_str("/<path>"),
    }
    if url.query().is_some() {
        out.push_str("?<redacted>");
    }
    if url.fragment().is_some() {
        out.push_str("#<redacted>");
    }
    Some(())
}

fn candidate(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._+-%@:/".contains(&byte)
}

fn ip_prefix(word: &str) -> Option<usize> {
    let word = word.trim_end_matches('.');
    if word.parse::<IpAddr>().is_ok() {
        return Some(word.len());
    }
    // IPv4 followed by a port, or IPv6 with a zone. Remove the zone along
    // with the address; interface names need not be exposed either.
    if let Some((host, port)) = word.rsplit_once(':')
        && (port.is_empty() || port.bytes().all(|b| b.is_ascii_digit()))
        && host.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return Some(word.len());
    }
    if let Some((ip, zone)) = word.split_once('%')
        && !zone.is_empty()
        && ip.parse::<std::net::Ipv6Addr>().is_ok()
    {
        return Some(word.len());
    }
    None
}

fn looks_like_email(word: &str) -> bool {
    word.rsplit_once('@').is_some_and(|(user, host)| {
        !user.is_empty()
            && user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-%".contains(&b))
            && !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    })
}

fn looks_like_jwt(word: &str) -> bool {
    let mut parts = word.split('.');
    let valid = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    parts
        .next()
        .is_some_and(|header| header.starts_with("eyJ") && valid(header))
        && parts.next().is_some_and(valid)
        && parts.next().is_some_and(valid)
        && parts.next().is_none()
}

fn looks_like_secret(word: &str) -> bool {
    if word.len() < 32 {
        return false;
    }
    let mut seen = 0u128;
    for b in word.bytes() {
        seen |= 1 << b;
    }
    let diversity = seen.count_ones();
    if word.bytes().all(|b| b.is_ascii_hexdigit()) {
        diversity >= 7
    } else {
        diversity >= 12
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_credentials_and_identifiers_before_publishing() {
        let input = concat!(
            "request https://unsafe-user:unsafe-pass@example.org/private/file?sig=unsafe-signature\n",
            "Authorization: Basic unsafe-header data\n",
            "Bearer unsafe-bearer\n",
            "Cookie: key=unsafe-cookie; other=unsafe-more\n",
            "response {\"password\":\"unsafe-quoted\", \"ok\":true}\n",
            "API_KEY=unsafe-key trailing words\n",
            "token \"unsafe-ambiguous\"\n",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJhIjoiYmMifQ.NtBuLWn3enLKq35UeYwYw\n",
            "hex 7b841d02ca8421dbe18726d5b437a390\n",
            "base64 wzF+8RuQpl4jESjYtwa/0UmqJBZ15kGtduw=\n",
            "disk /var/private/path ~/personal/file \"/path with spaces\" /escaped\\ path\n",
            "mail someone+alias@example.net\n",
            "connected to 192.0.2.12/32 [2001:db8::1]:123 and fe80::2%eth0\n",
            "secret=\"unsafe-unclosed\n",
        );
        let out = log(input.as_bytes());
        assert_eq!(out.omitted_lines, 2);
        assert!(out.redacted);
        assert!(!out.truncated);
        assert_eq!(
            out.lines,
            [
                "request https://example.org/<path>?<redacted>",
                "Authorization: <redacted>",
                "Bearer <redacted>",
                "Cookie: <redacted>",
                "response {\"password\":<redacted>, \"ok\":true}",
                "API_KEY=<redacted>",
                "jwt <redacted>",
                "hex <redacted>",
                "base64 <redacted>",
                "disk <path> <path> <path> <path>",
                "mail <email>",
                "connected to <ip><path> <ip>:123 and <ip>",
            ]
        );
    }

    #[test]
    fn scrubs_compound_credential_keys_and_omits_ambiguous_cli_values() {
        for (input, expected) in [
            ("dbPassword=marker more", Some("dbPassword=<redacted>")),
            ("clientSecret: marker", Some("clientSecret: <redacted>")),
            (
                "\"accessToken\": \"marker\"",
                Some("\"accessToken\": <redacted>"),
            ),
            (
                "AWS_SECRET_ACCESS_KEY=marker",
                Some("AWS_SECRET_ACCESS_KEY=<redacted>"),
            ),
            ("PGPASSWORD=marker psql", Some("PGPASSWORD=<redacted>")),
            ("SECRET_KEY_BASE=marker", Some("SECRET_KEY_BASE=<redacted>")),
            ("private_key: marker", Some("private_key: <redacted>")),
            ("clientApiKey=marker", Some("clientApiKey=<redacted>")),
            ("_MY_API_KEY_V2=marker", Some("_MY_API_KEY_V2=<redacted>")),
            ("--proxy-api-key=marker", Some("--proxy-api-key=<redacted>")),
            ("-passwd=marker", Some("-passwd=<redacted>")),
            ("--password marker", None),
            ("--client-secret marker", None),
        ] {
            let out = log(input.as_bytes());
            assert!(out.redacted, "{input}");
            assert_eq!(out.lines.first().map(String::as_str), expected, "{input}");
            assert_eq!(
                out.omitted_lines,
                usize::from(expected.is_none()),
                "{input}"
            );
            assert!(
                !out.lines.iter().any(|line| line.contains("marker")),
                "{input}"
            );
        }
    }

    #[test]
    fn quoted_credentials_are_suppressed_until_a_matching_delimiter() {
        let out = log(b"start\npassword=\"first\nsecond and \\\" escaped\nthird\" tail\nend\n");
        assert_eq!(out.lines, ["start", "end"]);
        assert_eq!(out.omitted_lines, 3);
        assert!(out.redacted);
    }

    #[test]
    fn pem_state_survives_corruption_and_requires_matching_end() {
        let out = log(b"start\n\xFF-----BEGIN PRIVATE KEY-----\nshort fragment\n\
            -----END CERTIFICATE-----\nstill private\n-----END PRIVATE KEY-----\n\
            resumed\n-----BEGIN CERTIFICATE-----\nunclosed\n");
        assert_eq!(out.lines, ["start", "resumed"]);
        assert_eq!(out.omitted_lines, 7);
        assert!(out.redacted);
    }

    #[test]
    fn bounds_and_invalid_rows_are_applied_without_leaking_cut_fragments() {
        let mut raw = b"clean\r\ninvalid \xff\ncontrol \x1b[1m\n".to_vec();
        raw.extend_from_slice("a界".repeat(257).as_bytes());
        raw.push(b'\n');
        raw.extend(std::iter::repeat_n(b'\n', MAX_BYTES - raw.len() - 14));
        raw.extend_from_slice(b"Bearer partial");
        let out = log(&raw);
        assert_eq!(out.lines[0], "clean");
        assert_eq!(out.lines[1], "a界".repeat(256));
        assert_eq!(out.lines.len(), MAX_LINES);
        assert!(out.omitted_lines > 3);
        assert!(out.truncated);
        assert!(!out.lines.iter().any(|line| line.contains("partial")));
    }

    #[test]
    fn bounds_rendered_output_when_redaction_expands_the_input() {
        let raw = "a@b ".repeat(150) + "\n";
        let out = log(raw.repeat(100).as_bytes());
        assert!(out.truncated);
        assert!(out.lines.len() < 100);
        assert!(out.lines.iter().map(|line| line.len() + 1).sum::<usize>() <= MAX_BYTES);
    }
}
