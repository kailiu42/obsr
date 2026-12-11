use std::{
    fmt,
    time::{Duration, SystemTime},
};

use serde_json::{Map, Value};

use crate::VerifyError;

/// The mechanism that authenticated a bearer token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenSource {
    /// Locally verified JWT with a public key from the issuer.
    Jwt,
    /// Active token authenticated by the issuer's RFC 7662 endpoint.
    Introspection,
}

/// Validated bearer identity and the provider-supplied claims used for authorization.
#[derive(Clone)]
pub struct VerifiedToken {
    /// The trusted issuer identifier, with its original spelling.
    pub issuer: String,
    /// The subject authenticated by the issuer.
    pub subject: String,
    /// Audiences supplied by the issuer, or empty if omitted during introspection.
    pub audiences: Vec<String>,
    /// The `client_id` claim, or `azp` when `client_id` is absent.
    pub client_id: Option<String>,
    /// The individual values from the space-delimited `scope` claim.
    pub scopes: Vec<String>,
    /// The expiration reported by the provider, without clock tolerance.
    pub expires_at: Option<SystemTime>,
    /// How the bearer token was verified.
    pub source: TokenSource,
    /// Verified claim object, omitted from debug output.
    pub claims: Value,
}

impl fmt::Debug for VerifiedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedToken")
            .field("source", &self.source)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl VerifiedToken {
    pub(crate) fn from_claims(
        claims: Value,
        issuer: &str,
        expected_audiences: &[String],
        clock_skew: Duration,
        source: TokenSource,
    ) -> Result<Self, VerifyError> {
        let map = claims.as_object().ok_or(VerifyError::InvalidClaims)?;
        let jwt = source == TokenSource::Jwt;
        match string_claim(map, "iss")? {
            Some(iss) if iss != issuer => return Err(VerifyError::InvalidIssuer),
            None if jwt => return Err(VerifyError::InvalidClaims),
            _ => {}
        }
        let subject = string_claim(map, "sub")?
            .filter(|subject| !subject.is_empty())
            .ok_or(VerifyError::InvalidClaims)?;
        let audiences = match map.get("aud") {
            Some(aud) => {
                let audiences = audiences(aud)?;
                if !audiences.iter().any(|aud| expected_audiences.contains(aud)) {
                    return Err(VerifyError::InvalidAudience);
                }
                audiences
            }
            None if jwt => return Err(VerifyError::InvalidClaims),
            None => Vec::new(),
        };
        let expires_at = date_claim(map, "exp")?;
        if jwt && expires_at.is_none() {
            return Err(VerifyError::InvalidClaims);
        }
        let now = SystemTime::now();
        validate_expiration(expires_at, now, clock_skew)?;
        validate_start_times(map, now, clock_skew)?;
        let client_id = match string_claim(map, "client_id")? {
            Some(id) => Some(id),
            None => string_claim(map, "azp")?,
        };
        let scopes = string_claim(map, "scope")?
            .into_iter()
            .flat_map(|value| value.split(' '))
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(Self {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            audiences,
            client_id: client_id.map(str::to_owned),
            scopes,
            expires_at,
            source,
            claims,
        })
    }
}

pub(crate) fn validate_expiration(
    expires_at: Option<SystemTime>,
    now: SystemTime,
    clock_skew: Duration,
) -> Result<(), VerifyError> {
    if let Some(exp) = expires_at
        && now
            .duration_since(exp)
            .is_ok_and(|elapsed| elapsed >= clock_skew)
    {
        return Err(VerifyError::Expired);
    }
    Ok(())
}

pub(crate) fn validate_start_times(
    claims: &Map<String, Value>,
    now: SystemTime,
    clock_skew: Duration,
) -> Result<(), VerifyError> {
    for claim in ["nbf", "iat"] {
        if let Some(date) = date_claim(claims, claim)?
            && date
                .duration_since(now)
                .is_ok_and(|ahead| ahead > clock_skew)
        {
            return Err(VerifyError::NotYetValid);
        }
    }
    Ok(())
}

pub(crate) fn string_claim<'a>(
    claims: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, VerifyError> {
    claims
        .get(name)
        .map(|value| value.as_str().ok_or(VerifyError::InvalidClaims))
        .transpose()
}

fn audiences(value: &Value) -> Result<Vec<String>, VerifyError> {
    if let Some(aud) = value.as_str() {
        return Ok(vec![aud.to_owned()]);
    }
    value
        .as_array()
        .ok_or(VerifyError::InvalidClaims)?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or(VerifyError::InvalidClaims)
        })
        .collect()
}

pub(crate) fn date_claim(
    claims: &Map<String, Value>,
    name: &str,
) -> Result<Option<SystemTime>, VerifyError> {
    let Some(value) = claims.get(name) else {
        return Ok(None);
    };
    let date = if let Some(seconds) = value.as_u64() {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
    } else if let Some(seconds) = value.as_i64() {
        SystemTime::UNIX_EPOCH.checked_sub(Duration::from_secs(seconds.unsigned_abs()))
    } else {
        let seconds = value.as_f64().ok_or(VerifyError::InvalidClaims)?;
        let elapsed =
            Duration::try_from_secs_f64(seconds.abs()).map_err(|_| VerifyError::InvalidClaims)?;
        if seconds < 0.0 {
            SystemTime::UNIX_EPOCH.checked_sub(elapsed)
        } else {
            SystemTime::UNIX_EPOCH.checked_add(elapsed)
        }
    };
    date.map(Some).ok_or(VerifyError::InvalidClaims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiration_is_exclusive_at_the_skew_boundary() {
        let exp = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let skew = Duration::from_secs(5);
        assert_eq!(
            validate_expiration(Some(exp), exp + skew - Duration::from_nanos(1), skew),
            Ok(())
        );
        assert_eq!(
            validate_expiration(Some(exp), exp + skew, skew),
            Err(VerifyError::Expired)
        );
        assert_eq!(
            validate_expiration(Some(exp), exp, Duration::ZERO),
            Err(VerifyError::Expired)
        );
    }
}
