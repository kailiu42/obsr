use std::{
    borrow::Cow,
    fs,
    path::{Path, PathBuf},
    str,
};

use roxmltree::{Document, Node};
use serde::Deserialize;

const COMPAT_QA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../obsr-compat-qa");
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
const MASKED: &str = "[masked]";

#[derive(Debug, Deserialize)]
struct Manifest {
    scenario: String,
    steps: Vec<RecordedStep>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RecordedStep {
    pub(super) name: String,
    pub(super) method: String,
    pub(super) path: String,
    pub(super) identity: String,
    pub(super) status: u16,
    pub(super) media_type: String,
}

#[derive(Debug)]
pub(super) struct Recording {
    directory: PathBuf,
    pub(super) steps: Vec<RecordedStep>,
}

impl Recording {
    pub(super) fn load(suite: &str) -> Self {
        let directory = Path::new(COMPAT_QA)
            .join("recordings/upstream/p1")
            .join(suite);
        let path = directory.join("manifest.json");
        let manifest: Manifest = serde_json::from_slice(&read(&path))
            .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
        assert_eq!(
            manifest.scenario,
            format!("p1/{suite}"),
            "{}",
            path.display()
        );
        Self {
            directory,
            steps: manifest.steps,
        }
    }

    pub(super) fn body(&self, index: usize, step: &RecordedStep) -> Vec<u8> {
        let extension = match step.media_type.as_str() {
            "application/xml" | "text/xml" => "xml",
            "text/plain" => "txt",
            "application/octet-stream" => "bin",
            other => panic!("{}: unhandled recording media type {other:?}", step.name),
        };
        read(
            &self
                .directory
                .join(format!("{:03}-{}.body.{extension}", index + 1, step.name)),
        )
    }
}

pub(super) fn scenario_body(suite: &str, file: &str) -> Vec<u8> {
    read(
        &Path::new(COMPAT_QA)
            .join("scenarios/p1/data")
            .join(suite)
            .join(file),
    )
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

pub(super) fn revision_srcmd5(body: &[u8], context: &str) -> String {
    let doc = parse_xml(body, context);
    let root = doc.root_element();
    assert!(
        root.has_tag_name("revision"),
        "{context}: expected a revision"
    );
    root.children()
        .find(|node| node.has_tag_name("srcmd5"))
        .and_then(|node| node.text())
        .unwrap_or_else(|| panic!("{context}: missing revision srcmd5"))
        .to_owned()
}

pub(super) fn assert_xml_eq(
    actual: &[u8],
    recorded: &[u8],
    masks: &[&str],
    unordered: &[&str],
    context: &str,
) {
    // Use absolute paths and only allow the known volatile values and OBSR-88 exception.
    // In particular, no mask can touch srcmd5, md5, xsrcmd5, lsrcmd5 or baserev.
    for &mask in masks {
        assert!(
            matches!(
                mask,
                "/revision/time"
                    | "/revision/version"
                    | "/revisionlist/revision/time"
                    | "/revisionlist/revision/version"
                    | "/directory/entry/@mtime"
            ),
            "{context}: unsupported XML mask {mask:?}; checksums must remain strict"
        );
    }
    for &path in unordered {
        assert_eq!(
            path, "/directory",
            "{context}: unsupported unordered XML path"
        );
    }

    let recorded = parse_xml(recorded, &format!("{context} recording"));
    let actual = parse_xml(actual, &format!("{context} response"));
    assert!(
        normalize(actual.root_element(), masks, unordered, false)
            == normalize(recorded.root_element(), masks, unordered, false),
        "{context}: XML differs after applying masks {masks:?} and unordered paths {unordered:?}\nrecorded:\n{}\nresponse:\n{}",
        recorded.input_text(),
        actual.input_text()
    );
}

fn parse_xml<'input>(body: &'input [u8], context: &str) -> Document<'input> {
    let text = str::from_utf8(body).unwrap_or_else(|error| panic!("{context}: {error}"));
    Document::parse(text).unwrap_or_else(|error| panic!("{context}: {error}\n{text}"))
}

type Name<'a> = (Option<&'a str>, &'a str);

#[derive(PartialEq, Eq)]
struct Element<'a> {
    name: Name<'a>,
    attributes: Vec<(Name<'a>, &'a str)>,
    children: Vec<Content<'a>>,
}

#[derive(PartialEq, Eq)]
enum Content<'a> {
    Element(Element<'a>),
    Text(Cow<'a, str>),
}

impl<'a> Content<'a> {
    fn element_order(&self) -> Option<(Name<'a>, Option<&'a str>)> {
        let Self::Element(element) = self else {
            return None;
        };
        let name = element
            .attributes
            .iter()
            .find_map(|&(key, value)| (key == (None, "name")).then_some(value));
        Some((element.name, name))
    }
}

fn normalize<'a>(
    node: Node<'a, '_>,
    masks: &[&str],
    unordered: &[&str],
    preserve_space: bool,
) -> Element<'a> {
    let tag = node.tag_name();
    let mut attributes: Vec<_> = node
        .attributes()
        .map(|attr| {
            let name = (attr.namespace(), attr.name());
            let value = if name.0.is_none() && masked(node, Some(name.1), masks) {
                MASKED
            } else {
                attr.value()
            };
            (name, value)
        })
        .collect();
    attributes.sort_unstable_by_key(|&(name, _)| name);

    let preserve_space = match node.attribute((XML_NAMESPACE, "space")) {
        Some("preserve") => true,
        Some("default") => false,
        _ => preserve_space,
    };
    // Like compat-qa, strip formatting whitespace, but keep leaf and mixed-content text.
    let strip = !preserve_space
        && node.children().any(|child| child.is_element())
        && node.children().filter_map(text).all(|value| {
            value
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        });
    let mask_text = masked(node, None, masks);
    let mut children = Vec::new();
    for child in node.children() {
        if child.is_element() {
            children.push(Content::Element(normalize(
                child,
                masks,
                unordered,
                preserve_space,
            )));
        } else if !strip && let Some(value) = text(child) {
            if let Some(Content::Text(previous)) = children.last_mut() {
                if !mask_text {
                    previous.to_mut().push_str(value);
                }
            } else {
                children.push(Content::Text(Cow::Borrowed(if mask_text {
                    MASKED
                } else {
                    value
                })));
            }
        }
    }

    // Do not reorder mixed content or children with the same tag and name.
    if unordered
        .iter()
        .any(|path| matches_path(node, path[1..].rsplit('/')))
        && children
            .iter()
            .all(|child| matches!(child, Content::Element(_)))
    {
        children.sort_by_key(Content::element_order);
    }

    Element {
        name: (tag.namespace(), tag.name()),
        attributes,
        children,
    }
}

fn text<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    if node.is_text() { node.text() } else { None }
}

fn masked(node: Node<'_, '_>, attribute: Option<&str>, masks: &[&str]) -> bool {
    masks.iter().any(|mask| {
        let mut path = mask[1..].rsplit('/');
        if let Some(attribute) = attribute
            && path.next().and_then(|segment| segment.strip_prefix('@')) != Some(attribute)
        {
            return false;
        }
        matches_path(node, path)
    })
}

fn matches_path<'a>(node: Node<'a, '_>, path: impl Iterator<Item = &'a str>) -> bool {
    // Allowed selectors are absolute, namespace-free paths.
    node.ancestors()
        .filter(Node::is_element)
        .map(|ancestor| {
            let tag = ancestor.tag_name();
            tag.namespace().is_none().then_some(tag.name())
        })
        .eq(path.map(Some))
}
