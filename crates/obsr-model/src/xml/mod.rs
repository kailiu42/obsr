//! Serde DTOs and codecs for the OBS XML wire format.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod about;
pub mod architecture;
pub mod attribute;
pub mod binary;
pub mod buildinfo;
pub mod collection;
pub mod configuration;
pub mod constraints;
pub mod directory;
pub mod group;
pub mod history;
pub mod keyinfo;
pub mod link;
pub mod package;
pub mod person;
pub mod project;
pub mod published;
pub mod result;
pub mod revision;
pub mod services;
pub mod status;
pub mod worker;

mod masked;
pub mod serde_helpers;
mod strict;
mod wire_value;

pub use about::About;
pub use architecture::Architecture;
pub use binary::BinaryList;
pub use buildinfo::BuildInfo;
pub use collection::PersonCollection;
pub use configuration::Configuration;
pub use constraints::Constraints;
pub use directory::Directory;
pub use group::Group;
pub use history::{BuildHistory, JobHistList};
pub use keyinfo::KeyInfo;
pub use link::Link;
pub use masked::Masked;
pub use package::PackageMeta;
pub use person::Person;
pub use project::ProjectMeta;
pub use published::{PublishedPath, PublishedRepoStatus};
pub use result::{BuildRepoStatus, BuildStatus, ResultList};
pub use revision::RevisionList;
pub use services::{ProjectServiceLink, ProjectServices, Services, ServicesError};
pub use status::ApiStatus;
pub use wire_value::WireValue;
pub use worker::WorkerStatus;

/// Failure to decode, encode or preserve content in an OBS XML document.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum XmlError {
    #[error("could not decode OBS XML: {0}")]
    Decode(#[from] quick_xml::DeError),
    #[error("could not encode OBS XML: {0}")]
    Encode(#[from] quick_xml::SeError),
    #[error("invalid OBS XML: {0}")]
    Syntax(#[from] quick_xml::Error),
    #[error("unsupported XML content at {path}")]
    Unsupported { path: String },
}

/// Reads an OBS response, ignoring unfamiliar fields for forward compatibility.
///
/// # Errors
///
/// Returns an error if the input cannot be deserialized into `T`.
pub fn from_str<'xml, T: Deserialize<'xml>>(input: &'xml str) -> Result<T, XmlError> {
    Ok(quick_xml::de::from_str(input)?)
}

/// Reads an OBS request, rejecting content that the DTO would discard.
///
/// Attribute order, formatting, comments and interleaving between different
/// child element names are immaterial in this check. The signature compares
/// attribute names, not value spellings; value validation is delegated to `T`.
///
/// # Errors
///
/// Returns an error on invalid XML, a DTO decoding failure or unsupported input.
pub fn from_str_strict<'xml, T: Deserialize<'xml> + Serialize>(
    input: &'xml str,
) -> Result<T, XmlError> {
    let original = strict::Document::parse(input)?;
    let value = from_str(input)?;
    let roundtrip = to_string(&value)?;
    original.check_preserved(&strict::Document::parse(&roundtrip)?)?;
    Ok(value)
}

/// Writes indented OBS XML without an XML declaration and with a final newline.
///
/// Matches OBS revision history's treatment of control characters: literal
/// `&#x…;` text is escaped by the XML writer, not emitted as an XML reference.
///
/// # Errors
///
/// Returns an error if the value cannot be serialized as XML.
pub fn to_string<T: Serialize + ?Sized>(value: &T) -> Result<String, XmlError> {
    let mut output = String::new();
    let mut serializer = quick_xml::se::Serializer::new(&mut output);
    serializer.indent(' ', 2);
    value.serialize(serializer)?;
    if let Some(first) = output.find(upstream_escapes) {
        let mut escaped = String::with_capacity(output.len() + 1);
        escaped.push_str(&output[..first]);
        for ch in output[first..].chars() {
            if upstream_escapes(ch) {
                // OBS applies str2utf8xml to the field before XMLout escapes it.
                write!(escaped, "&amp;#x{:x};", u32::from(ch))
                    .expect("formatting into a String cannot fail");
            } else {
                escaped.push(ch);
            }
        }
        output = escaped;
    }
    output.push('\n');
    Ok(output)
}

fn upstream_escapes(ch: char) -> bool {
    matches!(
        ch,
        '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\x7f' | '\u{fffe}' | '\u{ffff}'
    )
}
