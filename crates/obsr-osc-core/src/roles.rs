//! Inspect and edit local role assignments without reserializing OBS metadata.

use std::fmt;
use std::fmt::Write as _;
use std::ops::Range;

use obsr_model::types::LocalRole;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use thiserror::Error;

/// The kind of metadata document being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataKind {
    /// Project metadata.
    Project,
    /// Package metadata.
    Package,
}

impl MetadataKind {
    fn tag(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Package => "package",
        }
    }
}

/// A role holder; user logins and group titles are separate namespaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// A user login.
    Person(String),
    /// A group title.
    Group(String),
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Person(login) => f.write_str(login),
            Self::Group(group) => write!(f, "group:{group}"),
        }
    }
}

/// A change to make to local role assignments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleEdit {
    /// Grant each selected role.
    Add,
    /// Remove each selected role.
    Delete,
}

/// An unreadable OBS metadata document.
#[derive(Debug, Error)]
pub enum RoleXmlError {
    /// The XML reader could not parse the document.
    #[error("invalid metadata XML: {0}")]
    Xml(#[from] quick_xml::Error),
    /// The document does not have the expected OBS metadata structure.
    #[error("expected one <{0}> metadata document")]
    Document(&'static str),
}

/// One role directly assigned by a metadata document.
#[derive(Debug)]
pub struct Assignment {
    /// User or group holding the role.
    pub principal: Principal,
    /// The assigned role.
    pub role: LocalRole,
    span: Range<usize>,
}

/// A view of the local roles and their positions in the original XML.
#[derive(Debug)]
pub struct MetadataRoles<'xml> {
    xml: &'xml str,
    kind: MetadataKind,
    name: Option<String>,
    project: Option<String>,
    assignments: Vec<Assignment>,
    closing: Closing,
}

#[derive(Debug)]
enum Closing {
    EndTag(usize),
    EmptyTag(usize),
}

impl<'xml> MetadataRoles<'xml> {
    /// Read direct OBS `person` and `group` children from UTF-8 metadata.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid XML or a document with the wrong root.
    pub fn parse(xml: &'xml str, kind: MetadataKind) -> Result<Self, RoleXmlError> {
        // Reader offsets exclude the BOM, but edits address the original bytes.
        let document = xml.strip_prefix('\u{feff}').unwrap_or(xml);
        let offset = xml.len() - document.len();
        let mut reader = Reader::from_str(document);
        let mut depth = 0;
        let mut root_seen = false;
        let mut name = None;
        let mut project = None;
        let mut assignments = Vec::new();
        let mut pending = None;
        let mut closing = None;
        let invalid_document = || RoleXmlError::Document(kind.tag());
        loop {
            let start = offset + reader.buffer_position() as usize;
            let event = reader.read_event()?;
            let end = offset + reader.buffer_position() as usize;
            match event {
                Event::Start(ref tag) | Event::Empty(ref tag) => {
                    let empty = matches!(event, Event::Empty(_));
                    let attrs = Attributes::read(tag, depth, kind)?;
                    if depth == 0 {
                        if root_seen || tag.name().as_ref() != kind.tag() || attrs.namespaced {
                            return Err(invalid_document());
                        }
                        root_seen = true;
                        name = attrs.name;
                        project = attrs.project;
                        if empty {
                            closing = Some(Closing::EmptyTag(end - 2));
                        }
                    } else if let Some(assignment) = attrs.assignment(tag, start..end) {
                        if empty {
                            assignments.push(assignment);
                        } else {
                            pending = Some(assignment);
                        }
                    }
                    depth += usize::from(!empty);
                }
                Event::End(_) if depth > 0 => {
                    depth -= 1;
                    if depth == 0 {
                        closing = Some(Closing::EndTag(start));
                    } else if depth == 1
                        && let Some(mut assignment) = pending.take()
                    {
                        assignment.span.end = end;
                        assignments.push(assignment);
                    }
                }
                Event::Text(text)
                    if depth > 0 || text.trim_matches([' ', '\t', '\r', '\n']).is_empty() => {}
                Event::GeneralRef(reference) if depth > 0 => {
                    if reference.resolve_char_ref()?.is_none()
                        && quick_xml::escape::resolve_xml_entity(&reference).is_none()
                    {
                        return Err(invalid_document());
                    }
                }
                Event::CData(_) if depth > 0 => {}
                Event::Decl(_) if start == offset => {}
                Event::Comment(_) | Event::PI(_) => {}
                Event::Eof if depth == 0 => break,
                _ => return Err(invalid_document()),
            }
        }
        Ok(Self {
            xml,
            kind,
            name,
            project,
            assignments,
            closing: closing.ok_or_else(invalid_document)?,
        })
    }

    /// The project or package name declared in the document, if present.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The project declared by package metadata, if present.
    #[must_use]
    pub fn project(&self) -> Option<&str> {
        self.project.as_deref()
    }

    /// Take the local assignments in document order.
    pub fn into_assignments(self) -> Vec<Assignment> {
        self.assignments
    }

    /// Whether all selected roles already have the requested state.
    #[must_use]
    pub fn satisfies(&self, edit: RoleEdit, principal: &Principal, roles: &[LocalRole]) -> bool {
        roles
            .iter()
            .all(|role| self.contains(principal, *role) == (edit == RoleEdit::Add))
    }

    /// Produce edited XML, or `None` if there is nothing to change.
    ///
    /// Only matching direct role elements are removed. Additions preserve all original
    /// bytes except that a self-closing root must be opened.
    #[must_use]
    pub fn apply(
        &self,
        edit: RoleEdit,
        principal: &Principal,
        roles: &[LocalRole],
    ) -> Option<Vec<u8>> {
        match edit {
            RoleEdit::Add => self.add(principal, roles),
            RoleEdit::Delete => self.delete(principal, roles),
        }
    }

    fn contains(&self, principal: &Principal, role: LocalRole) -> bool {
        self.assignments
            .iter()
            .any(|assignment| assignment.principal == *principal && assignment.role == role)
    }

    fn add(&self, principal: &Principal, roles: &[LocalRole]) -> Option<Vec<u8>> {
        let mut missing = roles
            .iter()
            .enumerate()
            .filter(|(index, role)| {
                !roles[..*index].contains(role) && !self.contains(principal, **role)
            })
            .peekable();
        missing.peek()?;

        let (tag, attribute, name) = match principal {
            Principal::Person(login) => ("person", "userid", login),
            Principal::Group(group) => ("group", "groupid", group),
        };
        let name = quick_xml::escape::escape(name.as_str());
        let mut output = String::with_capacity(
            self.xml.len() + roles.len() * (tag.len() + attribute.len() + name.len() + 26),
        );
        let suffix = match self.closing {
            Closing::EndTag(index) => {
                output.push_str(&self.xml[..index]);
                index
            }
            Closing::EmptyTag(index) => {
                output.push_str(&self.xml[..index]);
                output.push('>');
                index + 2
            }
        };
        for (_, role) in missing {
            write!(output, r#"<{tag} {attribute}="{name}" role="{role}"/>"#)
                .expect("writing into a string cannot fail");
        }
        if matches!(self.closing, Closing::EmptyTag(_)) {
            output.push_str("</");
            output.push_str(self.kind.tag());
            output.push('>');
        }
        output.push_str(&self.xml[suffix..]);
        Some(output.into_bytes())
    }

    fn delete(&self, principal: &Principal, roles: &[LocalRole]) -> Option<Vec<u8>> {
        let mut removed = self
            .assignments
            .iter()
            .filter(|assignment| {
                assignment.principal == *principal && roles.contains(&assignment.role)
            })
            .peekable();
        removed.peek()?;
        let mut output = Vec::with_capacity(self.xml.len());
        let mut last = 0;
        let xml = self.xml.as_bytes();
        for assignment in removed {
            output.extend_from_slice(&xml[last..assignment.span.start]);
            last = assignment.span.end;
        }
        output.extend_from_slice(&xml[last..]);
        Some(output)
    }
}

#[derive(Default)]
struct Attributes {
    name: Option<String>,
    project: Option<String>,
    role: Option<LocalRole>,
    namespaced: bool,
}

impl Attributes {
    fn read(
        tag: &BytesStart<'_>,
        depth: usize,
        kind: MetadataKind,
    ) -> Result<Self, quick_xml::Error> {
        let mut attrs = Self::default();
        let id_key = match (depth, tag.name().as_ref()) {
            (1, "person") => Some("userid"),
            (1, "group") => Some("groupid"),
            _ => None,
        };
        for attribute in tag.attributes() {
            let attribute = attribute?;
            let key = attribute.key.as_ref();
            let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
            if depth == 0 {
                match key {
                    "name" => attrs.name = Some(value.into_owned()),
                    "project" if kind == MetadataKind::Package => {
                        attrs.project = Some(value.into_owned());
                    }
                    "xmlns" => attrs.namespaced = !value.is_empty(),
                    _ => {}
                }
            } else if let Some(id_key) = id_key {
                match key {
                    "role" => {
                        attrs.role = [
                            LocalRole::Bugowner,
                            LocalRole::Maintainer,
                            LocalRole::Reviewer,
                            LocalRole::Downloader,
                            LocalRole::Reader,
                        ]
                        .into_iter()
                        .find(|role| role.as_str() == value);
                    }
                    "xmlns" => attrs.namespaced = !value.is_empty(),
                    key if key == id_key => attrs.name = Some(value.into_owned()),
                    _ => {}
                }
            }
        }
        Ok(attrs)
    }

    fn assignment(self, tag: &BytesStart<'_>, span: Range<usize>) -> Option<Assignment> {
        let role = self.role?;
        let name = self.name?;
        if self.namespaced || name.is_empty() {
            return None;
        }
        let principal = if tag.name().as_ref() == "person" {
            Principal::Person(name)
        } else {
            Principal::Group(name)
        };
        Some(Assignment {
            principal,
            role,
            span,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_only_direct_assignments_for_the_selected_principal_and_role() {
        let nested = r#"<extra><person userid="A&amp;B" role="maintainer"/></extra>"#;
        let foreign = r#"<person xmlns="urn:extra" userid="A&amp;B" role="maintainer"/>"#;
        let other = r#"<person userid="A&amp;B" role="reviewer"/>"#;
        let matching = "<person role='maintainer' userid='A&#38;B'></person>";
        let duplicate = r#"<person userid="A&amp;B" role="maintainer"/>"#;
        let xml = format!(
            "\u{feff}<?xml version='1.0'?>\r\n<package name='pkg' other='x'>\
             {nested}{matching}<!--keep-->{foreign}{other}{duplicate}</package>\r\n"
        );
        let parsed = MetadataRoles::parse(&xml, MetadataKind::Package).expect("valid XML");
        let roles = [LocalRole::Maintainer];
        let person = Principal::Person("A&B".into());
        let edited = parsed
            .apply(RoleEdit::Delete, &person, &roles)
            .expect("direct roles must be removed");
        let expected = format!(
            "\u{feff}<?xml version='1.0'?>\r\n<package name='pkg' other='x'>\
             {nested}<!--keep-->{foreign}{other}</package>\r\n"
        );
        assert_eq!(edited, expected.as_bytes());
        let updated = std::str::from_utf8(&edited).expect("UTF-8 metadata");
        let parsed = MetadataRoles::parse(updated, MetadataKind::Package).expect("valid edit");
        assert!(parsed.satisfies(RoleEdit::Delete, &person, &roles));
        assert!(parsed.satisfies(RoleEdit::Add, &person, &[LocalRole::Reviewer]));
    }

    #[test]
    fn adds_escaped_roles_once_to_self_closing_metadata() {
        let xml = "<package name='pkg' />\n<!--trailing-->";
        let parsed = MetadataRoles::parse(xml, MetadataKind::Package).expect("valid XML");
        let person = Principal::Person("A&B\"".into());
        let roles = [
            LocalRole::Bugowner,
            LocalRole::Bugowner,
            LocalRole::Maintainer,
        ];
        let edited = parsed
            .apply(RoleEdit::Add, &person, &roles)
            .expect("roles must be added");
        let expected = concat!(
            "<package name='pkg' >",
            "<person userid=\"A&amp;B&quot;\" role=\"bugowner\"/>",
            "<person userid=\"A&amp;B&quot;\" role=\"maintainer\"/>",
            "</package>\n<!--trailing-->"
        );
        assert_eq!(edited, expected.as_bytes());
        let parsed = MetadataRoles::parse(expected, MetadataKind::Package).expect("valid edit");
        assert!(parsed.apply(RoleEdit::Add, &person, &roles).is_none());
    }

    #[test]
    fn rejects_an_incomplete_or_wrong_metadata_document() {
        for xml in [
            "<package><title>incomplete</title>",
            "<package/><package/>",
            "<package xmlns='urn:extension'/>",
            "<status code='ok'/>",
        ] {
            assert!(
                MetadataRoles::parse(xml, MetadataKind::Package).is_err(),
                "{xml}"
            );
        }
    }
}
