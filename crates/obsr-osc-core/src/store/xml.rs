use std::borrow::Cow;
use std::str;

use obsr_model::xml::{self, XmlError};
use quick_xml::events::Event;
use quick_xml::se::{EmptyElementHandling, Serializer};
use quick_xml::{Reader, XmlVersion};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{Store, StoreError};

impl Store {
    /// Reads UTF-8 XML with the expected root, preserving the original document.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or is not XML with the expected root.
    pub fn read_xml(&self, name: &str, root: &str) -> Result<Option<String>, StoreError> {
        let Some(raw) = self.read_file(name)? else {
            return Ok(None);
        };
        let text = String::from_utf8(raw).map_err(|_| self.invalid(name, "expected UTF-8 XML"))?;
        self.checked_xml(name, root, &text, false)?;
        Ok(Some(text))
    }

    /// Checks the XML root and writes the exact input bytes, or removes the file for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if the XML is invalid or cannot be written.
    pub fn write_xml(
        &self,
        name: &str,
        root: &str,
        value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        if let Some(raw) = value {
            self.checked_xml(name, root, self.xml_text(name, raw)?, false)?;
        }
        self.write_file(name, value)
    }

    pub(super) fn decode_xml<T: DeserializeOwned>(
        &self,
        name: &str,
        root: &str,
        value: &[u8],
        normalize_skipped: bool,
    ) -> Result<T, StoreError> {
        let text = self.checked_xml(name, root, self.xml_text(name, value)?, normalize_skipped)?;
        xml::from_str(&text).map_err(|source| self.xml_error(name, source))
    }

    pub(super) fn write_typed_xml(
        &self,
        name: &str,
        value: &impl Serialize,
        final_newline: bool,
    ) -> Result<(), StoreError> {
        let mut output = String::new();
        let mut serializer = Serializer::new(&mut output);
        serializer.indent(' ', 2);
        serializer.empty_element_handling(EmptyElementHandling::SelfClosedWithSpace);
        value
            .serialize(serializer)
            .map_err(|source| self.xml_error(name, source.into()))?;
        if final_newline {
            output.push('\n');
        }
        self.write_file(name, Some(output.as_bytes()))
    }

    fn xml_text<'a>(&self, name: &str, value: &'a [u8]) -> Result<&'a str, StoreError> {
        str::from_utf8(value).map_err(|_| self.invalid(name, "expected UTF-8 XML"))
    }

    fn checked_xml<'a>(
        &self,
        name: &str,
        root: &str,
        text: &'a str,
        normalize_skipped: bool,
    ) -> Result<Cow<'a, str>, StoreError> {
        check_document(text, root, normalize_skipped).map_err(|source| self.xml_error(name, source))
    }

    fn xml_error(&self, name: &str, source: XmlError) -> StoreError {
        StoreError::Xml {
            path: self.root.join(super::STORE_DIR).join(name),
            source,
        }
    }
}

fn check_document<'a>(
    text: &'a str,
    root: &str,
    normalize_skipped: bool,
) -> Result<Cow<'a, str>, XmlError> {
    let mut reader = Reader::from_str(text);
    let mut root_seen = false;
    let mut depth = 0;
    let mut output = String::new();
    let mut last = 0;
    let invalid_document = || XmlError::Unsupported {
        path: format!("/{root}"),
    };
    loop {
        let from = reader.buffer_position() as usize;
        match &reader.read_event()? {
            event @ (Event::Start(tag) | Event::Empty(tag)) => {
                if depth == 0 {
                    if root_seen || tag.name().as_ref() != root {
                        return Err(invalid_document());
                    }
                    root_seen = true;
                }
                let entry = normalize_skipped && depth == 1 && tag.name().as_ref() == "entry";
                for attribute in tag.attributes() {
                    let attribute = attribute.map_err(quick_xml::Error::from)?;
                    let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
                    if entry && attribute.key.as_ref() == "skipped" && value != "true" {
                        // Python osc treats even skipped="false" or skipped="" as set.
                        // Rewrite only the borrowed attribute value for DTO decoding.
                        let range = text
                            .substr_range(attribute.value.as_ref())
                            .ok_or_else(invalid_document)?;
                        output.push_str(&text[last..range.start]);
                        output.push_str("true");
                        last = range.end;
                    }
                }
                depth += usize::from(matches!(event, Event::Start(_)));
            }
            Event::End(_) if depth > 0 => depth -= 1,
            Event::Text(text) if depth > 0 || text.trim().is_empty() => {}
            Event::GeneralRef(reference) if depth > 0 => {
                if reference.resolve_char_ref()?.is_none()
                    && quick_xml::escape::resolve_xml_entity(reference).is_none()
                {
                    return Err(invalid_document());
                }
            }
            Event::CData(_) if depth > 0 => {}
            Event::Decl(_) if from == 0 => {}
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof if root_seen && depth == 0 => break,
            _ => return Err(invalid_document()),
        }
    }
    if last == 0 {
        Ok(Cow::Borrowed(text))
    } else {
        output.push_str(&text[last..]);
        Ok(Cow::Owned(output))
    }
}
