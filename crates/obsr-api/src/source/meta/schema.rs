use std::str;

use obsr_model::xml;
use quick_xml::{
    Reader, XmlVersion,
    escape::resolve_xml_entity,
    events::{BytesStart, Event},
};
use serde::{Serialize, de::DeserializeOwned};

use super::validation_failed;
use crate::error::ApiError;

#[derive(Clone, Copy)]
pub(super) enum Schema {
    Project,
    Package,
}

impl Schema {
    fn name(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Package => "package",
        }
    }
}

pub(super) fn parse_xml<T: DeserializeOwned + Serialize>(
    body: &[u8],
    schema: Schema,
) -> Result<T, ApiError> {
    let schema = schema.name();
    if body.is_empty() {
        return Err(validation_failed(format!(
            "Document is empty, not allowed for {schema}"
        )));
    }
    let xml = str::from_utf8(body).map_err(|_| {
        validation_failed(format!("{schema} validation error: Metadata must be UTF-8"))
    })?;
    if let Some((tag, end)) = unexpected_root(xml, schema) {
        // The reader's position excludes the BOM. OBS takes the line of the
        // end of the opening tag, not where the tag starts.
        let input = xml.strip_prefix('\u{feff}').unwrap_or(xml);
        let end = usize::try_from(end).expect("tag position is within the input");
        let line = input.as_bytes()[..end]
            .iter()
            .filter(|&&byte| byte == b'\n')
            .count()
            + 1;
        let name = tag.name().into_inner();
        return Err(validation_failed(format!(
            "{schema} validation error: {line}:0: ERROR: Expecting element {schema}, got {name}"
        )));
    }
    xml::from_str_strict(xml).map_err(|_| {
        validation_failed(format!(
            "{schema} validation error: Malformed or unrecognized metadata XML"
        ))
    })
}

fn unexpected_root<'a>(xml: &'a str, expected: &str) -> Option<(BytesStart<'a>, u64)> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().enable_all_checks(true);
    let mut root = None;
    let mut depth = 0;
    loop {
        let position = reader.buffer_position();
        let event = reader.read_event().ok()?;
        let opens = matches!(event, Event::Start(_));
        match event {
            Event::Start(tag) | Event::Empty(tag) => {
                let name = tag.name().into_inner();
                if depth == 0 && (root.is_some() || name == expected) {
                    // Let the strict decoder handle the expected root and all
                    // other failures; only a complete wrong root gets a diagnosis.
                    return None;
                }
                if !is_xml_name(name)
                    || !tag.attributes().all(|attr| {
                        attr.is_ok_and(|attr| {
                            is_xml_name(attr.key.into_inner())
                                && !attr.value.contains('<')
                                && attr
                                    .normalized_value(XmlVersion::Implicit1_0)
                                    .is_ok_and(|value| value.chars().all(is_xml_character))
                        })
                    })
                {
                    return None;
                }
                if depth == 0 {
                    root = Some((tag, reader.buffer_position()));
                }
                depth += usize::from(opens);
            }
            Event::End(_) => depth -= 1,
            Event::Text(text)
                if (depth > 0 && !text.contains("]]>"))
                    || text
                        .bytes()
                        .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) => {}
            Event::CData(_) if depth > 0 => {}
            Event::GeneralRef(reference)
                if depth > 0
                    && (resolve_xml_entity(&reference).is_some()
                        || reference
                            .resolve_char_ref()
                            .ok()
                            .flatten()
                            .is_some_and(is_xml_character)) => {}
            Event::Decl(decl) if position == 0 && decl.xml_version().is_ok() => {}
            Event::PI(pi)
                if is_xml_name(pi.target()) && !pi.target().eq_ignore_ascii_case("xml") => {}
            Event::Comment(_) => {}
            Event::Eof if depth == 0 => return root.filter(|_| xml.chars().all(is_xml_character)),
            _ => return None,
        }
    }
}

fn is_xml_name(name: &str) -> bool {
    // XML 1.0 NameStartChar and NameChar. Reader splits tags and attributes
    // without validating name syntax.
    fn start(ch: char) -> bool {
        matches!(
            ch,
            ':' | 'A'..='Z' | '_' | 'a'..='z'
                | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
                | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}'
                | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}'
                | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}'
        )
    }
    let mut chars = name.chars();
    chars.next().is_some_and(start)
        && chars.all(|ch| {
            start(ch) || matches!(ch, '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
        })
}

fn is_xml_character(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r') || (ch >= ' ' && !matches!(ch, '\u{fffe}' | '\u{ffff}'))
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, http::StatusCode, response::IntoResponse};
    use obsr_model::xml::{ApiStatus, PackageMeta, ProjectMeta, status::StatusItem};

    use super::*;

    async fn assert_validation_error(body: &[u8], schema: Schema, summary: &str) {
        let error = match schema {
            Schema::Package => parse_xml::<PackageMeta>(body, schema).unwrap_err(),
            Schema::Project => parse_xml::<ProjectMeta>(body, schema).unwrap_err(),
        };
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let status: ApiStatus = xml::from_str(str::from_utf8(&body).unwrap()).unwrap();
        assert_eq!(status.code, "validation_failed");
        assert_eq!(status.items, [StatusItem::Summary(summary.into())]);
    }

    #[tokio::test]
    async fn wrong_root_reports_its_name_and_start_tag_end_line() {
        // OBS upstream recording: p1/errors/invalid-xml.
        assert_validation_error(
            b"<not-a-package/>",
            Schema::Package,
            "package validation error: 1:0: ERROR: Expecting element package, got not-a-package",
        )
        .await;
        assert_validation_error(
            b"<?xml version=\"1.0\"?>\n<other/>\n",
            Schema::Project,
            "project validation error: 2:0: ERROR: Expecting element project, got other",
        )
        .await;
        assert_validation_error(
            "\u{feff}<other\n value=\">\"\n>\n<entry>&amp;</entry>\n</other>".as_bytes(),
            Schema::Package,
            "package validation error: 3:0: ERROR: Expecting element package, got other",
        )
        .await;
    }

    #[tokio::test]
    async fn empty_document_reports_the_schema() {
        assert_validation_error(
            b"",
            Schema::Project,
            "Document is empty, not allowed for project",
        )
        .await;
    }

    #[tokio::test]
    async fn malformed_or_unsupported_xml_keeps_the_generic_diagnostic() {
        for body in [
            "<other>",
            "<other><entry></other>",
            "<other/><extra/>",
            "<other/>junk",
            "<3/>",
            "<other>&unbound;</other>",
            "<package><unexpected/></package>",
        ] {
            assert_validation_error(
                body.as_bytes(),
                Schema::Package,
                "package validation error: Malformed or unrecognized metadata XML",
            )
            .await;
        }
        assert_validation_error(
            b"\xff",
            Schema::Project,
            "project validation error: Metadata must be UTF-8",
        )
        .await;
    }
}
