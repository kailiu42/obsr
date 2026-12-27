//! Wire types for independently hosted, immutable Yocto cache objects.
//!
//! A full GET carries `Content-Length` and SHA-256 `Repr-Digest`. A PUT
//! requires `If-None-Match: *`, `Content-Length`, and SHA-256 `Content-Digest`;
//! it never modifies an existing object. It returns `201` for a new object,
//! `204` for an identical verified retry, `409` for a key with different
//! content, and `422` for a request body whose checksum does not match.

use std::str::FromStr;

use obsr_model::{
    types::Sha256,
    yocto::{LayerPath, PlannedDownload, download_object_path_is_valid},
};
use reqwest::header::{CONTENT_ENCODING, HeaderMap, HeaderValue};
use sha2::{Digest as _, Sha256 as Hasher};

#[cfg(feature = "attribution")]
pub mod attribution;

/// The checksum of the complete PUT body, using the v1 SHA-256 digest syntax.
pub(crate) const CONTENT_DIGEST: &str = "content-digest";

/// Object namespaces within each explicitly selected trust domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CacheClass {
    /// BitBake shared-state entries.
    Sstate,
    /// Verified files from the download mirror, read-only to builds.
    Download,
    /// Immutable build plans.
    Plan,
    /// Immutable file attribution artifacts.
    Attribution,
}

impl CacheClass {
    /// The canonical path component for this class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sstate => "sstate",
            Self::Download => "download",
            Self::Plan => "plan",
            Self::Attribution => "attribution",
        }
    }
}

impl FromStr for CacheClass {
    type Err = InvalidCacheKey;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "sstate" => Ok(Self::Sstate),
            "download" => Ok(Self::Download),
            "plan" => Ok(Self::Plan),
            "attribution" => Ok(Self::Attribution),
            _ => Err(InvalidCacheKey),
        }
    }
}

/// The type of immutable evidence attached to a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttributionKind {
    /// BitBake task signature data.
    Sigdata,
    /// Differences against the previous task signatures.
    Diff,
}

/// The identity of an object, without an endpoint or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    domain: i64,
    class: CacheClass,
    path: LayerPath,
}

impl CacheKey {
    /// Builds a key from an explicit positive domain and a relative logical path.
    ///
    /// Downloads use canonical object paths, including versioned paths for SCM
    /// mirrors. BitBake stamps, locks, temporary files, and `git2/` are excluded.
    /// In particular `.done` files contain executable Python pickles and must
    /// never enter the mirror.
    ///
    /// # Errors
    ///
    /// Rejects nonpositive domains, invalid paths, and noncanonical or reserved
    /// download paths.
    pub fn new(domain: i64, class: CacheClass, path: &str) -> Result<Self, InvalidCacheKey> {
        if domain <= 0
            || (class == CacheClass::Download
                && (!download_object_path_is_valid(path) || reserved_download_path(path)))
        {
            return Err(InvalidCacheKey);
        }
        Ok(Self {
            domain,
            class,
            path: path.parse().map_err(|_| InvalidCacheKey)?,
        })
    }

    /// Builds a download key from the plan's object path, not its local filename.
    ///
    /// # Errors
    ///
    /// Rejects nonpositive domains and noncanonical or reserved download paths.
    pub fn planned_download(
        domain: i64,
        download: &PlannedDownload,
    ) -> Result<Self, InvalidCacheKey> {
        Self::new(domain, CacheClass::Download, download.object_path.as_str())
    }

    /// Builds a content-addressed attribution key scoped to a domain and plan.
    ///
    /// # Errors
    ///
    /// Rejects nonpositive domains.
    pub fn attribution(
        domain: i64,
        plan: &Sha256,
        kind: AttributionKind,
        sha: &Sha256,
    ) -> Result<Self, InvalidCacheKey> {
        let kind = match kind {
            AttributionKind::Sigdata => "sigdata",
            AttributionKind::Diff => "diff",
        };
        Self::new(
            domain,
            CacheClass::Attribution,
            &format!("{plan}/{kind}-{sha}.tar.zst"),
        )
    }

    /// The exact domain to authorize; clients do not infer ancestor grants.
    #[must_use]
    pub const fn domain(&self) -> i64 {
        self.domain
    }

    /// The requested object namespace.
    #[must_use]
    pub const fn class(&self) -> CacheClass {
        self.class
    }

    /// The validated decoded path, with slash-separated components.
    #[must_use]
    pub fn path(&self) -> &LayerPath {
        &self.path
    }
}

fn reserved_download_path(path: &str) -> bool {
    path.split('/').any(|part| {
        part == "git2"
            || [".done", ".lock", ".tmp"]
                .iter()
                .any(|suffix| part.ends_with(suffix))
    })
}

/// A domain, cache class, or relative path did not identify a cache object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid cache object key")]
pub struct InvalidCacheKey;

/// Metadata for the full unencoded representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheMetadata {
    /// The verified object checksum.
    pub sha256: Sha256,
    /// The verified object length in bytes.
    pub size: u64,
}

/// Successful outcomes of a conditional cache create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheCreation {
    /// No object previously occupied the key.
    Created,
    /// The immutable object already exists with the same bytes.
    AlreadyPresent,
}

pub(crate) fn single_header(
    headers: &HeaderMap,
    name: impl reqwest::header::AsHeaderName,
) -> Option<&HeaderValue> {
    let values = headers.get_all(name);
    let mut iter = values.iter();
    let first = iter.next()?;
    iter.next().is_none().then_some(first)
}

pub(crate) fn identity_encoding(headers: &HeaderMap) -> bool {
    !headers.contains_key(CONTENT_ENCODING)
        || single_header(headers, CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"))
}

pub(crate) struct CacheBody {
    remaining: u64,
    expected_digest: [u8; 32],
    hasher: Hasher,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum CacheBodyError {
    Length,
    Digest,
}

impl CacheBody {
    pub(crate) fn new(size: u64, digest: [u8; 32]) -> Self {
        Self {
            remaining: size,
            expected_digest: digest,
            hasher: Hasher::new(),
        }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<(), CacheBodyError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len() as u64)
            .ok_or(CacheBodyError::Length)?;
        self.hasher.update(bytes);
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<sha2::digest::Output<Hasher>, CacheBodyError> {
        if self.remaining != 0 {
            return Err(CacheBodyError::Length);
        }
        let actual = self.hasher.finalize();
        if actual[..] != self.expected_digest {
            return Err(CacheBodyError::Digest);
        }
        Ok(actual)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribution_keys_include_plan_kind_and_content_digest() {
        let plan: Sha256 = "a".repeat(64).parse().unwrap();
        let evidence: Sha256 = "b".repeat(64).parse().unwrap();
        for (kind, prefix) in [
            (AttributionKind::Sigdata, "sigdata"),
            (AttributionKind::Diff, "diff"),
        ] {
            let key = CacheKey::attribution(12, &plan, kind, &evidence).unwrap();
            assert_eq!(key.domain(), 12);
            assert_eq!(key.class(), CacheClass::Attribution);
            assert_eq!(
                key.path().as_str(),
                format!("{plan}/{prefix}-{evidence}.tar.zst")
            );
            let other = CacheKey::attribution(12, &plan, kind, &plan).unwrap();
            assert_ne!(key, other, "new evidence must not overwrite an old key");
        }
    }

    #[test]
    fn attribution_keys_require_a_positive_domain() {
        let sha: Sha256 = "a".repeat(64).parse().unwrap();
        for domain in [0, -1] {
            assert_eq!(
                CacheKey::attribution(domain, &sha, AttributionKind::Sigdata, &sha),
                Err(InvalidCacheKey)
            );
        }
    }
}
