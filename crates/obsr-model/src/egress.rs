//! Exact HTTPS destinations for the administrator-managed egress allowlist.

/// A lower-case DNS hostname and nonzero HTTPS port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EgressOrigin {
    host: String,
    port: u16,
}

/// An origin is not an exact DNS hostname and usable port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid HTTPS egress origin")]
pub struct InvalidEgressOrigin;

impl EgressOrigin {
    /// Constructs an origin without normalizing the supplied hostname.
    ///
    /// # Errors
    ///
    /// Rejects IP literals, wildcard names, single labels, uppercase letters,
    /// trailing dots, and port zero.
    pub fn new(host: String, port: u16) -> Result<Self, InvalidEgressOrigin> {
        let (_, suffix) = host.rsplit_once('.').ok_or(InvalidEgressOrigin)?;
        // Match the proxy's DNS-only policy, including legacy IPv4 spellings.
        if port == 0
            || host.len() > 253
            || suffix.bytes().all(|byte| byte.is_ascii_digit())
            || suffix
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
        {
            return Err(InvalidEgressOrigin);
        }
        Ok(Self { host, port })
    }

    /// Returns the exact DNS hostname.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the HTTPS port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
}
