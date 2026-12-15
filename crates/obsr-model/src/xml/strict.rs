use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use super::XmlError;

/// Store nodes in an arena so hostile nesting cannot overflow the stack on drop.
pub(super) struct Document {
    nodes: Vec<Node>,
}

struct Node {
    name: String,
    parent: Option<usize>,
    occurrence: usize,
    attributes: BTreeSet<String>,
    children: BTreeMap<String, Vec<usize>>,
    text: String,
}

impl Document {
    pub(super) fn parse(input: &str) -> Result<Self, XmlError> {
        if !input.chars().all(is_xml_character) {
            return Err(unsupported("/"));
        }
        let mut reader = Reader::from_str(input);
        let mut doc = Self { nodes: Vec::new() };
        let mut current = None;
        let mut declared = false;

        loop {
            match reader.read_event()? {
                Event::Start(tag) => current = Some(doc.add(&tag, current)?),
                Event::Empty(tag) => {
                    doc.add(&tag, current)?;
                }
                Event::End(_) => {
                    let id = current.ok_or_else(|| unsupported("/"))?;
                    current = doc.nodes[id].parent;
                }
                Event::Text(text) => doc.push_text(current, &text.xml10_content())?,
                Event::CData(text) => {
                    if current.is_none() {
                        return Err(unsupported("/"));
                    }
                    doc.push_text(current, &text.xml10_content())?;
                }
                Event::GeneralRef(reference) => {
                    let id = current.ok_or_else(|| unsupported("/"))?;
                    if let Some(ch) = reference.resolve_char_ref()?
                        && is_xml_character(ch)
                    {
                        doc.nodes[id].text.push(ch);
                    } else if let Some(value) = quick_xml::escape::resolve_xml_entity(&reference) {
                        doc.nodes[id].text.push_str(value);
                    } else {
                        return Err(unsupported(doc.path(id)));
                    }
                }
                Event::Decl(_) if !declared && doc.nodes.is_empty() => declared = true,
                Event::Comment(_) | Event::PI(_) => {}
                Event::Decl(_) | Event::DocType(_) => return Err(unsupported("/")),
                Event::Eof if current.is_none() && !doc.nodes.is_empty() => return Ok(doc),
                Event::Eof => return Err(unsupported("/")),
            }
        }
    }

    fn add(&mut self, tag: &BytesStart<'_>, parent: Option<usize>) -> Result<usize, XmlError> {
        let id = self.nodes.len();
        if parent.is_none() && id != 0 {
            return Err(unsupported("/"));
        }
        let name = tag.name().into_inner();
        let mut attributes = BTreeSet::new();
        for attribute in tag.attributes() {
            let attribute = attribute.map_err(quick_xml::Error::from)?;
            if !attribute
                .normalized_value(XmlVersion::Implicit1_0)?
                .chars()
                .all(is_xml_character)
            {
                return Err(unsupported(format!("@{}", attribute.key.into_inner())));
            }
            attributes.insert(attribute.key.into_inner().to_owned());
        }
        let occurrence = if let Some(parent) = parent {
            let children = &mut self.nodes[parent].children;
            let matches = if let Some(matches) = children.get_mut(name) {
                matches
            } else {
                children.entry(name.to_owned()).or_default()
            };
            matches.push(id);
            matches.len()
        } else {
            1
        };
        self.nodes.push(Node {
            name: name.to_owned(),
            parent,
            occurrence,
            attributes,
            children: BTreeMap::new(),
            text: String::new(),
        });
        Ok(id)
    }

    fn push_text(&mut self, parent: Option<usize>, text: &str) -> Result<(), XmlError> {
        if let Some(id) = parent {
            self.nodes[id].text.push_str(text);
        } else if !text.trim_matches(xml_space).is_empty() {
            return Err(unsupported("/"));
        }
        Ok(())
    }

    pub(super) fn check_preserved(&self, output: &Self) -> Result<(), XmlError> {
        let mut pending = vec![(0, 0)];
        while let Some((original, roundtrip)) = pending.pop() {
            let node = &self.nodes[original];
            let other = &output.nodes[roundtrip];
            if node.name != other.name {
                return Err(unsupported(self.path(original)));
            }
            if let Some(attribute) = node.attributes.difference(&other.attributes).next() {
                return Err(unsupported(format!("{}/@{attribute}", self.path(original))));
            }
            if !node.text.trim_matches(xml_space).is_empty() && node.text != other.text {
                return Err(unsupported(format!("{}/text()", self.path(original))));
            }
            for (name, children) in &node.children {
                let corresponding = other.children.get(name).map_or(&[][..], Vec::as_slice);
                if let Some(&missing) = children.get(corresponding.len()) {
                    return Err(unsupported(self.path(missing)));
                }
                pending.extend(children.iter().copied().zip(corresponding.iter().copied()));
            }
        }
        Ok(())
    }

    fn path(&self, id: usize) -> String {
        let mut nodes = Vec::new();
        let mut current = Some(id);
        while let Some(id) = current {
            let node = &self.nodes[id];
            nodes.push(node);
            current = node.parent;
        }
        let mut path = String::new();
        for node in nodes.into_iter().rev() {
            path.push('/');
            path.push_str(&node.name);
            if node.occurrence != 1 {
                write!(path, "[{}]", node.occurrence)
                    .expect("formatting into a String cannot fail");
            }
        }
        path
    }
}

fn xml_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

pub(super) fn is_xml_character(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r') || (ch >= ' ' && !matches!(ch, '\u{fffe}' | '\u{ffff}'))
}

fn unsupported(path: impl Into<String>) -> XmlError {
    XmlError::Unsupported { path: path.into() }
}
