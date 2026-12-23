use std::collections::HashSet;

use axum::{
    extract::Query,
    http::{HeaderMap, StatusCode, Uri, header},
};
use obsr_backend::source::{
    ByteRange, CommitEntry, CommitOptions, CommitTarget, DeferredOptions, ReadOptions,
};
use obsr_model::types::{FileName, LinkRev, RevSpec, Sha256};
use obsr_model::xml::{Directory, directory::DirectoryItem};
use serde::{Deserialize, Deserializer, de};

use crate::{auth::Principal, error::ApiError, source::invalid};

use super::{SourceRead, file_name, parse_xml, validation_failed, xml_input};

#[derive(Deserialize)]
pub(super) struct SourceQuery {
    pub(super) rev: Option<String>,
    linkrev: Option<LinkRev>,
    #[serde(default, deserialize_with = "binary_flag")]
    expand: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    pub(super) meta: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    pub(super) deleted: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    pub(super) emptylink: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    keeplink: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    repairlink: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    lastworking: Option<bool>,
    #[serde(default, deserialize_with = "binary_flag")]
    pub(super) withvalidate: Option<bool>,
    pub(super) view: Option<String>,
    pub(super) limit: Option<usize>,
    pub(super) startbefore: Option<u64>,
    time: Option<u64>,
    comment: Option<String>,
    #[serde(rename = "requestid")]
    request_id: Option<u64>,
}

impl SourceQuery {
    pub(super) fn parse(uri: &Uri) -> Result<Self, ApiError> {
        let query = Self::parse_file_read(uri)?;
        if query
            .revision()
            .is_some_and(|rev| rev.parse::<RevSpec>().is_err())
        {
            return Err(invalid("query"));
        }
        Ok(query)
    }

    pub(super) fn parse_file_read(uri: &Uri) -> Result<Self, ApiError> {
        Query::<Self>::try_from_uri(uri)
            .map(|Query(query)| query)
            .map_err(|_| invalid("query"))
    }

    pub(super) fn read(self) -> SourceRead {
        let deferred = self.deferred();
        SourceRead {
            rev: self.rev,
            options: ReadOptions {
                expand: self.expand.unwrap_or_default(),
                linkrev: self.linkrev,
                meta: self.meta.unwrap_or_default(),
                deferred,
                ..ReadOptions::default()
            },
        }
    }

    pub(super) fn commit<'a>(
        &'a self,
        actor: &'a Principal,
    ) -> Result<CommitOptions<'a>, ApiError> {
        let Principal::User { login, .. } = actor else {
            return Err(ApiError::authentication_required());
        };
        Ok(CommitOptions {
            user: login,
            comment: self.comment.as_deref(),
            request_id: self.request_id,
            expected_rev: None,
            deferred: self.deferred(),
        })
    }

    pub(super) fn revision(&self) -> Option<&str> {
        self.rev.as_deref()
    }

    pub(super) fn commit_target(&self) -> Result<CommitTarget, ApiError> {
        match self.revision() {
            None => Ok(CommitTarget::Revision),
            Some("upload") => Ok(CommitTarget::Upload),
            _ => Err(invalid("rev")),
        }
    }

    fn deferred(&self) -> DeferredOptions {
        DeferredOptions {
            keeplink: self.keeplink.unwrap_or_default(),
            repairlink: self.repairlink.unwrap_or_default(),
            lastworking: self.lastworking.unwrap_or_default(),
            emptylink: self.emptylink.unwrap_or_default(),
            time: self.time,
        }
    }
}

pub(crate) fn read_options(uri: &Uri) -> Result<ReadOptions, ApiError> {
    SourceQuery::parse_file_read(uri)?.read().standard()
}

pub(crate) fn binary_flag<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    struct Flag;

    impl de::Visitor<'_> for Flag {
        type Value = Option<bool>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("0 or 1")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            match value {
                "0" => Ok(Some(false)),
                "1" => Ok(Some(true)),
                _ => Err(de::Error::invalid_value(de::Unexpected::Str(value), &self)),
            }
        }
    }

    deserializer.deserialize_str(Flag)
}

pub(super) fn file_list(body: &[u8]) -> Result<Vec<CommitEntry>, ApiError> {
    let directory: Directory = parse_xml(xml_input(body)?)?;
    let entries = directory
        .items
        .into_iter()
        .map(|item| {
            let DirectoryItem::Entry(entry) = item else {
                return Err(validation_failed("Expected a directory of file entries"));
            };
            let name = entry
                .name
                .ok_or_else(|| validation_failed("Missing file name"))?;
            if name == "_attribute" {
                return Err(crate::source::unsupported("_attribute"));
            }
            let md5 = entry
                .md5
                .ok_or_else(|| validation_failed("Missing file checksum"))?;
            if let Some(hash) = entry.hash.as_deref()
                && !hash
                    .strip_prefix("sha256:")
                    .is_some_and(|hex| Sha256::try_from(hex).is_ok())
            {
                return Err(validation_failed("Invalid file validation checksum"));
            }
            Ok(CommitEntry {
                name: file_name(name)?,
                md5,
                hash: entry.hash,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut names = HashSet::with_capacity(entries.len());
    for entry in &entries {
        if !names.insert(&entry.name) {
            return Err(duplicate_file(&entry.name));
        }
    }
    Ok(entries)
}

fn duplicate_file(name: &FileName) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "duplicate_file",
        format!("duplicate file: {name}"),
    )
}

/// Only syntactically valid single byte ranges are served. Other range requests
/// are ignored, including conditional ranges whose validator cannot be applied.
pub(crate) fn byte_range(headers: &HeaderMap) -> Option<ByteRange> {
    if headers.contains_key(header::IF_RANGE) {
        return None;
    }
    let mut ranges = headers.get_all(header::RANGE).iter();
    let value = ranges.next()?.to_str().ok()?;
    if ranges.next().is_some() {
        return None;
    }
    parse_range(value)
}

fn parse_range(value: &str) -> Option<ByteRange> {
    let (unit, spec) = value.trim_ascii().split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (start, end) = spec.split_once('-')?;
    match (start, end) {
        ("", end) => Some(ByteRange::Suffix(decimal(end)?)),
        (start, "") => Some(ByteRange::From(decimal(start)?)),
        (start, end) => {
            let (start, end) = (decimal(start)?, decimal(end)?);
            (start <= end).then_some(ByteRange::Inclusive { start, end })
        }
    }
}

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // An overflowing start is past EOF, and overflowing ends and suffixes
    // cannot select more than the complete object.
    Some(value.parse().unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, response::IntoResponse};

    #[tokio::test]
    async fn file_list_rejects_duplicate_names() {
        for name in ["_link", "foo"] {
            let body = format!(
                r#"<directory>
                    <entry name="{name}" md5="00000000000000000000000000000000"/>
                    <entry name="{name}" md5="11111111111111111111111111111111"/>
                </directory>"#
            );
            let error = file_list(body.as_bytes()).expect_err("duplicate name");
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
            assert_eq!(error.code(), "duplicate_file");
            let xml = to_bytes(error.into_response().into_body(), 4096)
                .await
                .expect("error body");
            assert!(
                str::from_utf8(&xml)
                    .expect("UTF-8 status")
                    .contains(&format!("<summary>duplicate file: {name}</summary>"))
            );
        }
    }

    #[test]
    fn file_list_keeps_unique_entries_in_order() {
        let entries = file_list(
            br#"<directory>
                <entry name="foo" md5="00000000000000000000000000000000"/>
                <entry name="_link" md5="00000000000000000000000000000000"/>
            </directory>"#,
        )
        .expect("unique names");
        assert!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .eq(["foo", "_link"])
        );
    }

    #[test]
    fn encoded_boolean_queries_keep_their_wire_semantics() {
        let uri = Uri::from_static("/source/p/k?expand=%31&meta=%30");
        let options = read_options(&uri).expect("encoded numeric boolean flags");
        assert!(options.expand);
        assert!(!options.meta);

        let uri = Uri::from_static("/source/p/k?expand=true");
        let error = read_options(&uri).expect_err("boolean words are not OBS flags");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn malformed_or_unsupported_ranges_do_not_select_bytes() {
        let mut headers = HeaderMap::new();
        for range in ["bytes=2-1", "bytes=0-2,5-8", "items=1-5", "bytes=+1-"] {
            headers.insert(header::RANGE, range.parse().expect("test Range header"));
            assert_eq!(byte_range(&headers), None, "{range}");
        }
        headers.insert(
            header::RANGE,
            "bytes=-18446744073709551616"
                .parse()
                .expect("overflowing suffix"),
        );
        assert_eq!(byte_range(&headers), Some(ByteRange::Suffix(u64::MAX)));
        headers.append(
            header::RANGE,
            "bytes=0-".parse().expect("second Range header"),
        );
        assert_eq!(byte_range(&headers), None, "multiple Range fields");
    }
}
