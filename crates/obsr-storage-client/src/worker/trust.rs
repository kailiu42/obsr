use url::{Origin, Url};

use super::DataPlaneError::{self, UntrustedUrl};

/// HTTPS origins from local configuration, never from a job assignment.
#[derive(Clone)]
pub struct TrustedOrigins(Vec<Origin>);

fn https(raw: &str) -> Result<Url, DataPlaneError> {
    let (scheme, rest) = raw.split_once("://").ok_or(UntrustedUrl)?;
    let authority = rest.split(['/', '?', '#']).next().ok_or(UntrustedUrl)?;
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains('@')
        || raw.contains(['\\', '\r', '\n', '\t'])
    {
        return Err(UntrustedUrl);
    }
    let url = Url::parse(raw).map_err(|_| UntrustedUrl)?;
    if url.fragment().is_some() {
        return Err(UntrustedUrl);
    }
    Ok(url)
}

impl TrustedOrigins {
    pub fn new(origins: impl IntoIterator<Item = impl AsRef<str>>) -> Result<Self, DataPlaneError> {
        let mut trusted = Vec::new();
        for raw in origins {
            let raw = raw.as_ref();
            let url = https(raw)?;
            // Reject paths even when the URL parser would normalize them to "/".
            let (_, rest) = raw.split_once("://").ok_or(UntrustedUrl)?;
            if rest.strip_suffix('/').unwrap_or(rest).contains('/') || url.query().is_some() {
                return Err(UntrustedUrl);
            }
            trusted.push(url.origin());
        }
        if trusted.is_empty() {
            return Err(UntrustedUrl);
        }
        Ok(Self(trusted))
    }

    pub(super) fn parse(&self, raw: &str) -> Result<Url, DataPlaneError> {
        let url = https(raw)?;
        self.check(&url)?;
        Ok(url)
    }

    pub(super) fn check(&self, url: &Url) -> Result<(), DataPlaneError> {
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || !self.0.contains(&url.origin())
        {
            return Err(UntrustedUrl);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_match_normalized_authorities_only() {
        let trusted = TrustedOrigins::new(["https://STORE:443/"]).expect("origin");
        assert!(trusted.parse("https://store/blob?q=1").is_ok());
        for raw in [
            "http://store",
            "https://name@store",
            "https://@store",
            "https://store#x",
            "https://store:8443",
            "https://store.example",
        ] {
            assert!(trusted.parse(raw).is_err());
        }
        for raw in [
            "https://store/x",
            "https://store/a/..",
            "https://store?x",
            "http://store",
        ] {
            assert!(TrustedOrigins::new([raw]).is_err());
        }
    }
}
