use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::{mem, str};

use anyhow::{Context, Result, ensure};
use roxmltree::{Document, Node, ParsingOptions};

use super::selector::{Selector, Target, name_matches};
use crate::rewrite::Origin;

const MAX_NODES: u32 = 100_000;
// Bound the stack used by recursive traversal independently of the node limit.
const MAX_DEPTH: usize = 256;
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const MAX_PREDICATE_BYTES: usize = 80;

#[derive(Clone, Copy, Debug)]
pub(super) enum Whitespace {
    Preserve,
    SpacePreserve,
    StripFormatting,
}

#[derive(Debug)]
pub(super) enum Content {
    Element(usize),
    Text(String, Option<Box<Origin>>),
}

#[derive(Debug)]
pub(super) struct Attribute {
    pub(super) name: String,
    namespace: Option<String>,
    pub(super) value: String,
    pub(super) origin: Option<Box<Origin>>,
    pub(super) optional: bool,
}

impl Attribute {
    pub(super) fn expanded(&self) -> (Option<&str>, &str) {
        (self.namespace.as_deref(), local_name(&self.name))
    }
}

#[derive(Debug)]
pub(super) struct Element {
    pub(super) name: String,
    namespace: Option<String>,
    pub(super) parent: Option<usize>,
    pub(super) attributes: Vec<Attribute>,
    pub(super) bindings: Vec<(String, String)>,
    pub(super) children: Vec<Content>,
    pub(super) index: SiblingIndex,
    pub(super) protected: bool,
    pub(super) optional: bool,
    pub(super) unordered: bool,
}

impl Element {
    pub(super) fn expanded(&self) -> (Option<&str>, &str) {
        (self.namespace.as_deref(), &self.name)
    }

    pub(super) fn key(&self) -> (Option<&str>, &str, Option<&str>) {
        (self.namespace.as_deref(), &self.name, self.identity())
    }

    fn identity(&self) -> Option<&str> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name == "name")
            .map(|attribute| attribute.value.as_str())
    }
}

#[derive(Debug)]
pub(super) struct SiblingIndex {
    pub(super) ordinal: usize,
    pub(super) position: usize,
    total: usize,
    named: bool,
}

impl Default for SiblingIndex {
    fn default() -> Self {
        Self {
            ordinal: 1,
            position: 1,
            total: 1,
            named: false,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Tree {
    pub(super) elements: Vec<Element>,
}

impl Tree {
    pub(super) fn parse(input: &[u8], whitespace: Whitespace) -> Result<Self> {
        let source = str::from_utf8(input).context("XML is not UTF-8")?;
        let source = normalize_line_endings(source);
        let doc = Document::parse_with_options(
            &source,
            ParsingOptions {
                allow_dtd: false,
                nodes_limit: MAX_NODES,
                ..ParsingOptions::default()
            },
        )
        .context("parsing XML")?;
        let mut tree = Self::default();
        tree.push(&source, doc.root_element(), None, whitespace, 0)?;
        tree.reindex();
        Ok(tree)
    }

    fn push(
        &mut self,
        source: &str,
        node: Node<'_, '_>,
        parent: Option<usize>,
        whitespace: Whitespace,
        depth: usize,
    ) -> Result<usize> {
        ensure!(
            depth < MAX_DEPTH,
            "XML exceeds maximum element depth {MAX_DEPTH}"
        );
        let id = self.elements.len();
        let tag = node.tag_name();
        // Expanded names lose the original prefix, which C14N must preserve even
        // when several prefixes map to the same namespace.
        let name = source[node.range().start + 1..]
            .split([' ', '\t', '\n', '\r', '/', '>'])
            .next()
            .context("missing XML element name")?
            .to_owned();
        let protected =
            is_checksum(&name) || parent.is_some_and(|parent| self.elements[parent].protected);
        let mut bindings = Vec::new();
        let parent_node = node.parent_element();
        for binding in node.namespaces() {
            let prefix = binding.name();
            if prefix == Some("xml") {
                continue;
            }
            let uri = binding.uri();
            ensure!(
                prefix.is_none() || !uri.is_empty(),
                "XML 1.0 cannot undeclare a named namespace"
            );
            let previous = parent_node
                .and_then(|node| node.lookup_namespace_uri(prefix))
                .unwrap_or_default();
            if uri != previous {
                ensure!(
                    (prefix.is_none() && uri.is_empty()) || absolute_namespace(uri),
                    "XML canonicalization requires an absolute namespace URI"
                );
                bindings.push((prefix.unwrap_or_default().to_owned(), uri.to_owned()));
            }
        }
        bindings.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        let mut attributes: Vec<_> = node
            .attributes()
            .map(|attribute| Attribute {
                name: source[attribute.range_qname()].to_owned(),
                namespace: attribute.namespace().map(str::to_owned),
                value: attribute.value().to_owned(),
                origin: None,
                optional: false,
            })
            .collect();
        attributes.sort_unstable_by(|a, b| a.expanded().cmp(&b.expanded()));
        self.elements.push(Element {
            name,
            namespace: tag
                .namespace()
                .filter(|uri| !uri.is_empty())
                .map(str::to_owned),
            parent,
            attributes,
            bindings,
            children: Vec::new(),
            index: SiblingIndex::default(),
            protected,
            optional: false,
            unordered: false,
        });
        let strip = match (whitespace, node.attribute((XML_NAMESPACE, "space"))) {
            (Whitespace::Preserve, _) => Whitespace::Preserve,
            (_, Some("preserve")) => Whitespace::SpacePreserve,
            (_, Some("default")) => Whitespace::StripFormatting,
            _ => whitespace,
        };
        let strip_here = !protected
            && matches!(strip, Whitespace::StripFormatting)
            && node.children().any(|child| child.is_element())
            && node.children().filter_map(text).all(xml_whitespace);
        let mut children = Vec::new();
        for child in node.children() {
            if child.is_element() {
                children.push(Content::Element(self.push(
                    source,
                    child,
                    Some(id),
                    strip,
                    depth + 1,
                )?));
            } else if !strip_here && let Some(value) = text(child).filter(|value| !value.is_empty())
            {
                if let Some(Content::Text(previous, _)) = children.last_mut() {
                    previous.push_str(value);
                } else {
                    children.push(Content::Text(value.to_owned(), None));
                }
            }
        }
        self.elements[id].children = children;
        Ok(id)
    }

    pub(super) fn select(&self, selector: &Selector<'_>) -> Vec<Target> {
        let mut targets = Vec::new();
        for (id, element) in self.elements.iter().enumerate() {
            if let Some(attribute) = selector.attribute() {
                for (index, candidate) in element.attributes.iter().enumerate() {
                    if name_matches(attribute, &candidate.name)
                        && selector.matches(self, id, Some(&candidate.name))
                    {
                        targets.push(Target::Attribute(id, index));
                    }
                }
            } else if selector.matches(self, id, None) {
                targets.push(Target::Element(id));
            }
        }
        targets
    }

    pub(super) fn reindex(&mut self) {
        for id in 0..self.elements.len() {
            self.index_children(id);
        }
    }

    fn index_children(&mut self, id: usize) {
        let children = mem::take(&mut self.elements[id].children);
        let element_ids = || {
            children.iter().filter_map(|child| match child {
                Content::Element(id) => Some(*id),
                Content::Text(..) => None,
            })
        };
        let mut names = HashMap::<&str, (usize, usize)>::new();
        let mut identities = HashMap::<(&str, &str), usize>::new();
        for child in element_ids().map(|id| &self.elements[id]) {
            names.entry(&child.name).or_default().0 += 1;
            if let Some(identity) = child.identity() {
                *identities.entry((&child.name, identity)).or_default() += 1;
            }
        }
        let indices: Vec<_> = element_ids()
            .enumerate()
            .map(|(position, id)| {
                let child = &self.elements[id];
                let (total, ordinal) = names.entry(&child.name).or_default();
                *ordinal += 1;
                let named = child
                    .identity()
                    .is_some_and(|identity| identities[&(child.name.as_str(), identity)] == 1);
                (
                    id,
                    SiblingIndex {
                        ordinal: *ordinal,
                        position: position + 1,
                        total: *total,
                        named,
                    },
                )
            })
            .collect();
        for (id, index) in indices {
            self.elements[id].index = index;
        }
        self.elements[id].children = children;
    }

    pub(super) fn sort_children(&mut self, id: usize) -> Result<()> {
        self.elements[id].unordered = true;
        let element = &self.elements[id];
        let count = element
            .children
            .iter()
            .filter(|child| matches!(child, Content::Element(_)))
            .count();
        if count < 2 {
            return Ok(());
        }
        ensure!(
            !element.protected,
            "unordered selector targets a strict checksum at {}",
            self.path(id)
        );
        ensure!(
            count == element.children.len(),
            "unordered selector cannot change mixed content at {}",
            self.path(id)
        );
        let mut children = mem::take(&mut self.elements[id].children);
        children.sort_by_cached_key(|child| match child {
            Content::Element(id) => self.canonical(*id),
            Content::Text(..) => unreachable!("sortable children are all elements"),
        });
        self.elements[id].children = children;
        self.index_children(id);
        Ok(())
    }

    pub(super) fn canonical(&self, id: usize) -> String {
        let mut output = String::new();
        self.write_element(id, &mut output);
        output
    }

    fn write_element(&self, id: usize, output: &mut String) {
        let element = &self.elements[id];
        output.push('<');
        output.push_str(&element.name);
        for (prefix, uri) in &element.bindings {
            output.push_str(" xmlns");
            if !prefix.is_empty() {
                output.push(':');
                output.push_str(prefix);
            }
            output.push_str("=\"");
            escape(output, uri, Escape::Attribute);
            output.push('"');
        }
        for attribute in &element.attributes {
            output.push(' ');
            output.push_str(&attribute.name);
            output.push_str("=\"");
            escape(output, &attribute.value, Escape::Attribute);
            output.push('"');
        }
        output.push('>');
        for child in &element.children {
            match child {
                Content::Text(text, _) => escape(output, text, Escape::Text),
                Content::Element(id) => self.write_element(*id, output),
            }
        }
        output.push_str("</");
        output.push_str(&element.name);
        output.push('>');
    }

    pub(super) fn string_value(&self, id: usize) -> String {
        let mut value = String::new();
        self.write_string_value(id, &mut value);
        value
    }

    fn write_string_value(&self, id: usize, value: &mut String) {
        for child in &self.elements[id].children {
            match child {
                Content::Element(id) => self.write_string_value(*id, value),
                Content::Text(text, _) => value.push_str(text),
            }
        }
    }

    pub(super) fn path(&self, id: usize) -> String {
        let mut path = String::new();
        self.write_path(id, &mut path);
        path
    }

    fn write_path(&self, id: usize, path: &mut String) {
        let element = &self.elements[id];
        if let Some(parent) = element.parent {
            self.write_path(parent, path);
        }
        path.push('/');
        path.push_str(&element.name);
        if element.index.named
            && let Some(name) = element.identity().filter(|name| {
                name.len() <= MAX_PREDICATE_BYTES && !name.chars().any(char::is_control)
            })
        {
            let quote = if !name.contains('\'') {
                Some('\'')
            } else if !name.contains('"') {
                Some('"')
            } else {
                None
            };
            if let Some(quote) = quote {
                let _ = write!(path, "[@name={quote}{name}{quote}]");
                return;
            }
        }
        if element.index.total > 1 {
            let _ = write!(path, "[{}]", element.index.ordinal);
        }
    }
}

fn absolute_namespace(uri: &str) -> bool {
    let Some((scheme, _)) = uri.split_once(':') else {
        return false;
    };
    let mut chars = scheme.bytes();
    chars.next().is_some_and(|ch| ch.is_ascii_alphabetic())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'-' | b'.'))
}

fn normalize_line_endings(mut source: &str) -> Cow<'_, str> {
    let Some(first) = source.find('\r') else {
        return Cow::Borrowed(source);
    };
    // XML normalizes physical line endings before expanding character references.
    // In particular, a literal CR adjacent to &#xD; must not change that reference.
    let mut normalized = String::with_capacity(source.len());
    let mut next = Some(first);
    while let Some(cr) = next {
        normalized.push_str(&source[..cr]);
        normalized.push('\n');
        source = &source[cr + 1..];
        source = source.strip_prefix('\n').unwrap_or(source);
        next = source.find('\r');
    }
    normalized.push_str(source);
    Cow::Owned(normalized)
}

pub(super) fn text<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    if node.is_text() { node.text() } else { None }
}

pub(super) fn xml_whitespace(value: &str) -> bool {
    value
        .bytes()
        .all(|ch| matches!(ch, b' ' | b'\t' | b'\n' | b'\r'))
}

fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

pub(super) fn is_checksum(name: &str) -> bool {
    matches!(
        local_name(name),
        "srcmd5" | "md5" | "xsrcmd5" | "lsrcmd5" | "verifymd5" | "hdrmd5"
    )
}

#[derive(Clone, Copy)]
pub(super) enum Escape {
    Attribute,
    Text,
}

pub(super) fn escape(output: &mut String, value: &str, context: Escape) {
    let mut start = 0;
    for (offset, ch) in value.bytes().enumerate() {
        let escaped = match (ch, context) {
            (b'&', _) => "&amp;",
            (b'<', _) => "&lt;",
            (b'\r', _) => "&#xD;",
            (b'>', Escape::Text) => "&gt;",
            (b'"', Escape::Attribute) => "&quot;",
            (b'\t', Escape::Attribute) => "&#x9;",
            (b'\n', Escape::Attribute) => "&#xA;",
            _ => continue,
        };
        output.push_str(&value[start..offset]);
        output.push_str(escaped);
        start = offset + 1;
    }
    output.push_str(&value[start..]);
}
