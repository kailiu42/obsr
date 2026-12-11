use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use url::Url;

use super::{ApiError, validate_url};

// Python quote(..., safe="/:"): retain only RFC 3986 unreserved bytes, slash and colon.
const PATH: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');
const QUERY: &AsciiSet = &PATH.add(b'/').add(b':');

/// A validated OBS API base URL.
#[derive(Clone, Debug)]
pub struct ApiUrl(Url);

/// Values accepted by the upstream `makeurl` query builder.
#[derive(Clone, Copy, Debug)]
pub enum QueryValue<'a> {
    /// An ordinary string.
    Text(&'a str),
    /// An OBS boolean encoded as `0` or `1`.
    Bool(bool),
    /// A decimal integer.
    Number(i64),
    /// Repeated unbracketed parameters, in the order given.
    Repeated(&'a [&'a str]),
    /// Repeated `key[]` parameters, in the order given.
    List(&'a [&'a str]),
}

impl ApiUrl {
    /// Wrap an HTTP(S) base URL without user information, query, or fragment.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid base URLs.
    pub fn new(url: Url) -> Result<Self, ApiError> {
        validate_url(&url)?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(ApiError::Url);
        }
        Ok(Self(url))
    }

    /// Append quote-encoded path segments and query pairs to the API base.
    ///
    /// # Errors
    ///
    /// Rejects dot segments because URL normalization would change the requested path.
    pub fn join(
        &self,
        segments: &[&str],
        query: &[(&str, QueryValue<'_>)],
    ) -> Result<Url, ApiError> {
        let mut path = utf8_percent_encode(self.0.path().trim_end_matches('/'), PATH).to_string();
        for segment in segments {
            let segment = segment.trim_matches('/');
            if segment.split('/').any(|piece| matches!(piece, "." | "..")) {
                return Err(ApiError::Url);
            }
            path.push('/');
            path.extend(utf8_percent_encode(segment, PATH));
        }
        let mut result = self.0.clone();
        result.set_path(&path);
        let mut encoded = String::new();
        // Upstream moves bracket-array keys to the end when renaming them.
        for &(key, value) in query {
            match value {
                QueryValue::Text(text) => push_pair(&mut encoded, key, text, ""),
                QueryValue::Bool(value) => {
                    push_pair(&mut encoded, key, if value { "1" } else { "0" }, "")
                }
                QueryValue::Number(value) => push_pair(&mut encoded, key, &value.to_string(), ""),
                QueryValue::Repeated(values) => {
                    for value in values {
                        push_pair(&mut encoded, key, value, "");
                    }
                }
                QueryValue::List(_) => {}
            }
        }
        for &(key, value) in query {
            if let QueryValue::List(values) = value {
                for value in values {
                    push_pair(&mut encoded, key, value, "%5B%5D");
                }
            }
        }
        result.set_query((!encoded.is_empty()).then_some(encoded.as_str()));
        Ok(result)
    }

    /// Resolve `osc api` input without interpreting `//name` as a different host.
    ///
    /// # Errors
    ///
    /// Rejects invalid URLs and embedded credentials.
    pub fn resolve(&self, input: &str) -> Result<Url, ApiError> {
        let url = if input.split_once("://").is_some_and(|(scheme, _)| {
            !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        }) {
            Url::parse(input)
        } else {
            // An OBS name such as `home:user` is a path, not a URL scheme.
            let base = self.0.as_str().trim_end_matches('/');
            let path = input.trim_start_matches('/');
            Url::parse(&format!("{base}/{path}"))
        }
        .map_err(|_| ApiError::Url)?;
        validate_url(&url)?;
        Ok(url)
    }
}

fn push_pair(output: &mut String, key: &str, value: &str, key_suffix: &str) {
    if !output.is_empty() {
        output.push('&');
    }
    quote_plus(output, key);
    output.push_str(key_suffix);
    output.push('=');
    quote_plus(output, value);
}

fn quote_plus(output: &mut String, value: &str) {
    let mut parts = value.split(' ');
    if let Some(first) = parts.next() {
        output.extend(utf8_percent_encode(first, QUERY));
        for part in parts {
            output.push('+');
            output.extend(utf8_percent_encode(part, QUERY));
        }
    }
}
