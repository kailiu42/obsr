//! Serialization and validation of working-copy file manifests.

use std::collections::HashSet;
use std::str;

use obsr_model::types::{FileName, PackageName};
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem};
use obsr_model::xml::{self, Directory, XmlError};
use quick_xml::events::{BytesStart, Event};
use quick_xml::se::{EmptyElementHandling, Serializer};
use quick_xml::{Reader, XmlVersion};
use serde::Serialize as _;

use super::WcError;
use crate::config::GeneralOptions;
use crate::store::{ProjectPackages, Store};
use crate::util::fnmatch;

/// Produce an osc `_files` document without discarding unfamiliar data.
///
/// Apply service-file, size, include, and exclude rules to manifest entries.
///
/// # Errors
///
/// Returns an error for an invalid directory document or file name.
pub fn annotate(
    raw: &[u8],
    options: &GeneralOptions,
    size_limit: Option<u64>,
) -> Result<Vec<u8>, WcError> {
    annotate_with_skips(raw, options, size_limit, &[])
}

/// Annotate the manifest, also keeping explicitly selected files skipped.
///
/// # Errors
///
/// Returns an error for an invalid directory document or file name.
pub fn annotate_with_skips(
    raw: &[u8],
    options: &GeneralOptions,
    size_limit: Option<u64>,
    skipped: &[&str],
) -> Result<Vec<u8>, WcError> {
    rewrite(raw, false, |name, size| {
        should_skip(name, size, options, size_limit) || skipped.contains(&name)
    })
    .map(String::into_bytes)
}

/// Keep existing skips without applying checkout filters to newly committed files.
pub(super) fn annotate_commit(raw: &[u8], skipped: &[&str]) -> Result<Vec<u8>, WcError> {
    rewrite(raw, false, |name, _| {
        is_service_file(name) || skipped.contains(&name)
    })
    .map(String::into_bytes)
}

pub(super) fn is_service_file(name: &str) -> bool {
    name.starts_with("_service:") || name.starts_with("_service_")
}

pub(super) fn should_skip(
    name: &str,
    size: Option<u64>,
    options: &GeneralOptions,
    size_limit: Option<u64>,
) -> bool {
    is_service_file(name)
        || size_limit.is_some_and(|limit| limit != 0 && size.is_some_and(|size| size > limit))
        || options
            .exclude_files
            .iter()
            .any(|pattern| fnmatch(pattern, name))
        || (!options.include_files.is_empty()
            && !options
                .include_files
                .iter()
                .any(|pattern| fnmatch(pattern, name)))
}

pub(super) fn set_packages(store: &Store, packages: &ProjectPackages) -> Result<(), WcError> {
    let mut text = String::new();
    let mut serializer = Serializer::new(&mut text);
    serializer.indent(' ', 2);
    serializer.empty_element_handling(EmptyElementHandling::SelfClosedWithSpace);
    packages.serialize(serializer).map_err(XmlError::from)?;
    store.write_file("_packages", Some(text.as_bytes()))?;
    Ok(())
}

pub(super) fn file_name(name: &str) -> Result<FileName, WcError> {
    FileName::try_from(name).map_err(|error| WcError::Invalid(error.to_string()))
}

pub(super) fn package_name(name: &str) -> Result<PackageName, WcError> {
    PackageName::try_from(name).map_err(|error| WcError::Invalid(error.to_string()))
}

pub(super) fn xml_text(raw: &[u8]) -> Result<&str, WcError> {
    str::from_utf8(raw).map_err(|_| WcError::Invalid("expected UTF-8 XML".into()))
}

/// Read a pending manifest, accepting all spellings of the Python osc skip marker.
pub(super) fn pending(raw: &[u8]) -> Result<Directory, WcError> {
    let text = xml_text(raw)?;
    let mut reader = Reader::from_str(text);
    loop {
        match reader.read_event().map_err(xml_error)? {
            Event::Start(tag) | Event::Empty(tag) if tag.name().as_ref() == "directory" => break,
            Event::Text(text) if text.trim().is_empty() => {}
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
            _ => return Err(WcError::Invalid("expected a <directory> element".into())),
        }
    }
    match xml::from_str(text) {
        Ok(directory) => Ok(directory),
        Err(_) => {
            // Historical stores can mark a file skipped with an empty or non-boolean value.
            let normalized = rewrite(raw, true, |_, _| false)?;
            Ok(xml::from_str(&normalized)?)
        }
    }
}

pub(super) fn entries(listing: &Directory) -> impl Iterator<Item = &DirectoryEntry> {
    listing.items.iter().filter_map(|item| match item {
        DirectoryItem::Entry(entry) => Some(entry),
        _ => None,
    })
}

pub(super) fn validate_entries(listing: &Directory) -> Result<(), WcError> {
    let mut seen = HashSet::new();
    for entry in entries(listing) {
        let name = entry.name.as_deref().unwrap_or_default();
        file_name(name)?;
        if !seen.insert(name) {
            return Err(WcError::Invalid(format!(
                "duplicate file {name:?} in directory"
            )));
        }
        if let Some(error) = &entry.error {
            return Err(WcError::Invalid(format!("broken files meta: {error}")));
        }
        if entry.md5.is_none() || entry.size.is_none() || entry.mtime.is_none() {
            return Err(WcError::Invalid(format!(
                "incomplete files meta for {name:?}"
            )));
        }
    }
    if !seen.is_empty() && listing.rev.is_none() {
        return Err(WcError::Invalid("missing rev attribute in _files".into()));
    }
    Ok(())
}

fn xml_error(error: impl Into<quick_xml::Error>) -> WcError {
    XmlError::Syntax(error.into()).into()
}

fn rewrite(
    raw: &[u8],
    normalize_existing_skip: bool,
    should_skip: impl Fn(&str, Option<u64>) -> bool,
) -> Result<String, WcError> {
    let mut reader = Reader::from_str(xml_text(raw)?);
    let mut out = String::with_capacity(raw.len() + 1);
    let mut depth = 0;
    let mut open = false;
    let mut root = false;
    loop {
        match reader.read_event().map_err(xml_error)? {
            event @ (Event::Start(_) | Event::Empty(_)) => {
                let empty = matches!(event, Event::Empty(_));
                let (Event::Start(tag) | Event::Empty(tag)) = event else {
                    unreachable!("matched an opening XML element");
                };
                if depth == 0 {
                    if root || tag.name().as_ref() != "directory" {
                        return Err(WcError::Invalid("expected one <directory> element".into()));
                    }
                    root = true;
                }
                close_start(&mut out, &mut open);
                write_start(
                    &mut out,
                    &tag,
                    depth == 1,
                    normalize_existing_skip,
                    &should_skip,
                )?;
                if empty {
                    out.push_str(" />");
                } else {
                    depth += 1;
                    open = true;
                }
            }
            Event::End(tag) if depth != 0 => {
                depth -= 1;
                if open {
                    out.push_str(" />");
                    open = false;
                } else {
                    out.push_str("</");
                    out.push_str(tag.name().as_ref());
                    out.push('>');
                }
            }
            Event::Text(text) if depth != 0 => {
                let value = text.xml10_content();
                if !value.is_empty() {
                    close_start(&mut out, &mut open);
                    push_escaped(&mut out, &value, false);
                }
            }
            Event::CData(text) if depth != 0 => {
                let value = text.xml10_content();
                if !value.is_empty() {
                    close_start(&mut out, &mut open);
                    push_escaped(&mut out, &value, false);
                }
            }
            Event::GeneralRef(reference) if depth != 0 => {
                close_start(&mut out, &mut open);
                if let Some(ch) = reference.resolve_char_ref().map_err(xml_error)? {
                    push_char(&mut out, ch, false);
                } else if let Some(value) = quick_xml::escape::resolve_xml_entity(&reference) {
                    push_escaped(&mut out, value, false);
                } else {
                    return Err(WcError::Invalid("unknown XML entity in directory".into()));
                }
            }
            Event::Text(text) if text.trim().is_empty() => {}
            Event::Decl(_) if !root => {}
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof if root && depth == 0 => break,
            _ => return Err(WcError::Invalid("invalid XML directory document".into())),
        }
    }
    out.push('\n');
    Ok(out)
}

fn write_start(
    out: &mut String,
    tag: &BytesStart<'_>,
    child: bool,
    normalize_existing_skip: bool,
    should_skip: &impl Fn(&str, Option<u64>) -> bool,
) -> Result<(), WcError> {
    let tag_name = tag.name();
    let is_entry = child && tag_name.as_ref() == "entry";
    let mut name = None;
    let mut size = None;
    let mut skipped = None;
    out.push('<');
    out.push_str(tag_name.as_ref());
    for attribute in tag.attributes() {
        let attribute = attribute.map_err(xml_error)?;
        let key = attribute.key.as_ref();
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(xml_error)?;
        out.push(' ');
        out.push_str(key);
        out.push_str("=\"");
        let start = out.len();
        push_escaped(out, &value, true);
        if is_entry && key == "skipped" {
            skipped = Some(start..out.len());
        }
        out.push('"');
        if is_entry {
            match key {
                "name" => name = Some(value),
                "size" if !value.is_empty() => {
                    size =
                        Some(value.parse().map_err(|_| {
                            WcError::Invalid(format!("invalid file size {value:?}"))
                        })?);
                }
                _ => {}
            }
        }
    }
    if is_entry {
        let name = name.as_deref().unwrap_or_default();
        file_name(name)?;
        let skip = should_skip(name, size);
        match skipped {
            Some(range) if normalize_existing_skip || skip => out.replace_range(range, "true"),
            None if skip => out.push_str(" skipped=\"true\""),
            _ => {}
        }
    }
    Ok(())
}

fn close_start(out: &mut String, open: &mut bool) {
    if *open {
        out.push('>');
        *open = false;
    }
}

fn push_escaped(out: &mut String, value: &str, attribute: bool) {
    for ch in value.chars() {
        push_char(out, ch, attribute);
    }
}

fn push_char(out: &mut String, ch: char, attribute: bool) {
    match ch {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        '"' if attribute => out.push_str("&quot;"),
        '\t' if attribute => out.push_str("&#09;"),
        '\n' if attribute => out.push_str("&#10;"),
        '\r' if attribute => out.push_str("&#13;"),
        _ => out.push(ch),
    }
}

#[cfg(test)]
mod tests {
    use super::annotate;
    use crate::config::GeneralOptions;

    #[test]
    fn preserves_extension_elements_while_applying_manifest_filters() {
        let mut options = GeneralOptions::default();
        options.include_files.push("*.txt".into());
        options.exclude_files.push("omitted.txt".into());
        let xml = b"<directory ext='preserved'><vendor note='a &amp; b'><child></child></vendor>\n  <entry size='9' name='small.txt' flag='present'/><entry name='large.txt' size='11'/><entry name='omitted.txt'/><entry name='other'/><entry name='_service_job:small.txt'/></directory>";
        let result = annotate(xml, &options, Some(10)).expect("working-copy manifest");
        assert_eq!(
            result,
            b"<directory ext=\"preserved\"><vendor note=\"a &amp; b\"><child /></vendor>\n  <entry size=\"9\" name=\"small.txt\" flag=\"present\" /><entry name=\"large.txt\" size=\"11\" skipped=\"true\" /><entry name=\"omitted.txt\" skipped=\"true\" /><entry name=\"other\" skipped=\"true\" /><entry name=\"_service_job:small.txt\" skipped=\"true\" /></directory>\n"
        );
    }

    #[test]
    fn rejects_a_missing_entry_name() {
        let result = annotate(
            b"<directory><entry size='0'/></directory>",
            &GeneralOptions::default(),
            None,
        );
        assert!(
            result
                .expect_err("entry without name")
                .to_string()
                .contains("invalid filename")
        );
    }
}
