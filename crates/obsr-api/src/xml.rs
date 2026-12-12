use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::error::{ApiError, XML_CONTENT_TYPE};

pub(crate) const BACKEND_XML_CONTENT_TYPE: &str = "text/xml";

/// XML rendered by the Rails frontend rather than forwarded from the backend.
pub(crate) fn response<T: Serialize>(value: &T) -> Result<Response, ApiError> {
    let content = obsr_model::xml::to_string(value).map_err(ApiError::internal)?;
    Ok(([(CONTENT_TYPE, XML_CONTENT_TYPE)], content).into_response())
}

pub(crate) fn backend_response<T: Serialize>(value: &T) -> Result<Response, ApiError> {
    backend_response_with(value, std::convert::identity)
}

pub(crate) fn backend_response_with<T: Serialize>(
    value: &T,
    rewrite: impl FnOnce(String) -> String,
) -> Result<Response, ApiError> {
    let content = obsr_model::xml::to_string(value).map_err(ApiError::internal)?;
    Ok(([(CONTENT_TYPE, BACKEND_XML_CONTENT_TYPE)], rewrite(content)).into_response())
}

pub(crate) fn backend_list_response<T: Serialize>(
    value: &T,
    is_empty: bool,
) -> Result<Response, ApiError> {
    if !is_empty {
        return backend_response(value);
    }
    backend_response_with(value, |mut content| {
        // XML::Structured keeps a newline inside empty directory and revisionlist roots.
        if let Some(open) = content.strip_suffix("/>\n") {
            let end = open.find(' ').unwrap_or(open.len());
            content.truncate(open.len());
            content.push_str(">\n</");
            content.extend_from_within(1..end);
            content.push_str(">\n");
        }
        content
    })
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use obsr_model::xml::directory::{Directory, DirectoryEntry, DirectoryItem};

    use super::*;

    #[tokio::test]
    async fn xml_origin_changes_only_the_media_type() {
        let directory = Directory::default();
        let rails = response(&directory).expect("render Rails directory");
        let backend = backend_response(&directory).expect("render backend directory");

        assert_eq!(
            rails.headers()[CONTENT_TYPE],
            "application/xml; charset=utf-8"
        );
        assert_eq!(backend.headers()[CONTENT_TYPE], "text/xml");
        assert_eq!(
            to_bytes(rails.into_body(), 4096).await.expect("Rails body"),
            to_bytes(backend.into_body(), 4096)
                .await
                .expect("backend body")
        );
    }

    #[tokio::test]
    async fn only_empty_backend_lists_expand_the_root() {
        let mut directory = Directory {
            name: Some("a&b".into()),
            ..Default::default()
        };
        let response = backend_list_response(&directory, true).unwrap();
        assert_eq!(response.headers()[CONTENT_TYPE], BACKEND_XML_CONTENT_TYPE);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body, "<directory name=\"a&amp;b\">\n</directory>\n");

        directory.items.push(DirectoryItem::Entry(DirectoryEntry {
            name: Some("file".into()),
            ..Default::default()
        }));
        let response = backend_list_response(&directory, false).unwrap();
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(body, obsr_model::xml::to_string(&directory).unwrap());
    }
}
