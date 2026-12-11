use reqwest::header::{HeaderMap, WWW_AUTHENTICATE};

use super::AuthError;

#[derive(Default)]
pub(super) struct Challenge {
    pub resource_metadata: Option<String>,
    pub insufficient_scope: bool,
}

impl Challenge {
    pub fn parse(headers: &HeaderMap) -> Result<Self, AuthError> {
        let mut parsed = Self::default();
        for header in headers.get_all(WWW_AUTHENTICATE) {
            let mut input =
                std::str::from_utf8(header.as_bytes()).map_err(|_| AuthError::InvalidChallenge)?;
            let mut bearer = false;
            let mut metadata_seen = false;
            let mut error_seen = false;
            while !input.is_empty() {
                input = input.trim_start_matches([' ', '\t', ',']);
                if input.is_empty() {
                    break;
                }
                let (name, rest) = take_token(input);
                if name.is_empty() {
                    return Err(AuthError::InvalidChallenge);
                }
                let rest = rest.trim_start_matches([' ', '\t']);
                if let Some(value) = rest.strip_prefix('=')
                    && (bearer || !value.starts_with('=') && !value.starts_with(','))
                {
                    // An auth-param belongs to the current challenge. A comma in a
                    // quoted-string is data, not the start of another challenge.
                    let (value, rest) = take_value(value.trim_start_matches([' ', '\t']))?;
                    if bearer && name.eq_ignore_ascii_case("resource_metadata") {
                        if metadata_seen
                            || parsed
                                .resource_metadata
                                .as_ref()
                                .is_some_and(|v| v != &value)
                        {
                            return Err(AuthError::InvalidChallenge);
                        }
                        metadata_seen = true;
                        parsed.resource_metadata = Some(value);
                    } else if bearer && name.eq_ignore_ascii_case("error") {
                        if error_seen {
                            return Err(AuthError::InvalidChallenge);
                        }
                        error_seen = true;
                        parsed.insufficient_scope |= value == "insufficient_scope";
                    }
                    input = rest.trim_start_matches([' ', '\t']);
                    if !input.is_empty() && !input.starts_with(',') {
                        return Err(AuthError::InvalidChallenge);
                    }
                } else {
                    bearer = name.eq_ignore_ascii_case("bearer");
                    metadata_seen = false;
                    error_seen = false;
                    input = rest;
                    // token68 (including padding) is not an auth-param.
                    let (arg, tail) = split_member(input);
                    if !arg.is_empty() && arg.trim_end_matches('=').bytes().all(is_token68) {
                        input = tail;
                    }
                }
            }
        }
        Ok(parsed)
    }
}

fn take_token(input: &str) -> (&str, &str) {
    let end = input.bytes().take_while(|&byte| is_token(byte)).count();
    input.split_at(end)
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn is_token68(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte)
}

fn split_member(input: &str) -> (&str, &str) {
    let (member, tail) = input.split_at(input.find(',').unwrap_or(input.len()));
    (member.trim_end_matches([' ', '\t']), tail)
}

fn take_value(input: &str) -> Result<(String, &str), AuthError> {
    if let Some(quoted) = input.strip_prefix('"') {
        let mut value = String::new();
        let mut escaped = false;
        for (index, ch) in quoted.char_indices() {
            match ch {
                '"' if !escaped => return Ok((value, &quoted[index + 1..])),
                '\\' if !escaped => escaped = true,
                _ => {
                    value.push(ch);
                    escaped = false;
                }
            }
        }
        return Err(AuthError::InvalidChallenge);
    }
    let (value, rest) = take_token(input);
    if value.is_empty() {
        return Err(AuthError::InvalidChallenge);
    }
    Ok((value.to_owned(), rest))
}
