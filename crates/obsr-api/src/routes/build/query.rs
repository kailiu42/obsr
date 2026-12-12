//! OBS query strings distinguish a bare switch from an explicit empty value.

use std::collections::HashMap;

use axum::http::StatusCode;
use url::form_urlencoded;

use crate::error::ApiError;
pub(crate) use crate::source::unsupported;

const MAX_FILTER_COMBINATIONS: usize = 256;

/// Bound independent backend calls before dispatch. An omitted filter
/// selects all values in one call rather than skipping that dimension.
pub(super) fn check_combinations(filters: &str, counts: &[usize]) -> Result<(), ApiError> {
    let combinations = counts
        .iter()
        .fold(1usize, |total, &count| total.saturating_mul(count.max(1)));
    if combinations > MAX_FILTER_COMBINATIONS {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_parameter",
            format!("too many {filters} combinations (maximum {MAX_FILTER_COMBINATIONS})"),
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
pub(crate) struct Query(HashMap<String, Vec<String>>);

impl Query {
    pub(crate) fn parse(
        raw: Option<&str>,
        single: &[&str],
        repeated: &[&str],
        switches: &[&str],
    ) -> Result<Self, ApiError> {
        let mut query = Self::default();
        for field in raw.unwrap_or_default().split('&').filter(|s| !s.is_empty()) {
            let (name, value) = form_urlencoded::parse(field.as_bytes())
                .next()
                .expect("nonempty form field");
            let flag = switches.contains(&name.as_ref());
            let multi = repeated.contains(&name.as_ref());
            if !flag && !multi && !single.contains(&name.as_ref()) {
                return Err(bad(format!("unknown parameter '{name}'")));
            }
            let value = if flag && !field.contains('=') {
                "1".into()
            } else if flag && !matches!(value.as_ref(), "0" | "1") {
                return Err(bad(format!("invalid boolean parameter '{name}'")));
            } else {
                value.into_owned()
            };
            if !multi && query.0.contains_key(name.as_ref()) {
                return Err(bad(format!("duplicate parameter '{name}'")));
            }
            query.0.entry(name.into_owned()).or_default().push(value);
        }
        Ok(query)
    }

    pub(crate) fn one(&self, name: &str) -> Option<&str> {
        self.many(name).first().map(String::as_str)
    }

    pub(crate) fn many(&self, name: &str) -> &[String] {
        self.0.get(name).map_or(&[], Vec::as_slice)
    }

    pub(super) fn take_many(&mut self, name: &str) -> Vec<String> {
        self.0.remove(name).unwrap_or_default()
    }

    pub(crate) fn flag(&self, name: &str) -> bool {
        self.one(name) == Some("1")
    }
}

fn bad(summary: String) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "400", summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_before_checking_cardinality_and_preserves_value_order() {
        let parse = |raw| Query::parse(Some(raw), &["start"], &["package"], &["last"]);
        let query = parse("package=a%3Ab&last&package=c%2Bd").expect("valid filters");
        assert_eq!(query.many("package"), ["a:b", "c+d"]);
        assert!(query.flag("last"));
        assert!(!parse("last=0").expect("false flag").flag("last"));
        for invalid in [
            "last=",
            "last=true",
            "last&last=1",
            "start=1&%73tart=2",
            "other",
        ] {
            assert_eq!(
                parse(invalid).expect_err(invalid).status(),
                StatusCode::BAD_REQUEST
            );
        }
    }
}
