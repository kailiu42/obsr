use std::{collections::HashMap, str::FromStr};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request},
    http::{Method, StatusCode, header},
};
use url::form_urlencoded;

use crate::{app::AppState, error::ApiError, source::invalid};

pub(super) const MAX_MATCH_BYTES: usize = 8 * 1024;
// Allow a fully percent-encoded expression plus room for pagination/selectors.
const MAX_FORM_BYTES: usize = 32 * 1024;

#[derive(Debug, Default)]
pub(super) struct Params(HashMap<String, String>);

impl Params {
    pub(super) async fn read(mut request: Request, state: &AppState) -> Result<Self, ApiError> {
        let mut params = Self::default();
        params.add(request.uri().query().unwrap_or_default().as_bytes())?;
        if request.method() != Method::POST {
            return Ok(params);
        }

        let is_form = request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| {
                value.to_str().is_ok_and(|value| {
                    value.split(';').next().is_some_and(|encoding| {
                        encoding
                            .trim()
                            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                    })
                })
            });
        DefaultBodyLimit::max(state.max_body_size.min(MAX_FORM_BYTES)).apply(&mut request);
        let body = Bytes::from_request(request, state).await.map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                invalid("search form")
            }
        })?;
        if !body.is_empty() {
            if !is_form {
                return Err(ApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "invalid_parameter",
                    "Search POST bodies must be URL-encoded forms",
                ));
            }
            params.add(&body)?;
        }
        Ok(params)
    }

    fn add(&mut self, encoded: &[u8]) -> Result<(), ApiError> {
        if encoded.len() > MAX_FORM_BYTES {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "illegal_xpath_error",
                "Encoded search parameters are too large",
            ));
        }
        for (key, value) in form_urlencoded::parse(encoded) {
            if self.0.contains_key(key.as_ref()) {
                return Err(invalid("duplicate search parameter"));
            }
            self.0.insert(key.into_owned(), value.into_owned());
        }
        Ok(())
    }

    pub(super) fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub(super) fn number<T: FromStr>(&self, key: &str) -> Result<Option<T>, ApiError> {
        self.get(key)
            .map(|value| value.parse().map_err(|_| invalid(key)))
            .transpose()
    }
}
