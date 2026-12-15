use std::collections::BTreeSet;
use std::str;
use std::sync::LazyLock;

use obsr_model::types::{NameError, PackageName, ProjectName, RepoName};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion, escape};
use regex::Regex;

pub(super) type Issue = (String, String);

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error(transparent)]
    Encoding(#[from] str::Utf8Error),
    #[error(transparent)]
    Xml(#[from] quick_xml::Error),
    #[error(transparent)]
    Name(#[from] NameError),
    #[error("{0}")]
    Shape(&'static str),
}

// The built-in OBS tracker forms from src/api/db/seeds.rb. A word boundary
// avoids matching tracker names inside unrelated labels such as `notboo#123`.
static CHANGES_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:",
        r"(?i:bnc|bsc|boo)[ \t]*[#:][ \t]*(?P<bug_id>[0-9]+)",
        r"|CVE-(?P<cve>[0-9]{4}-[0-9]+)",
        r"|(?:gh|github)#(?P<github>[\w-]+/[\w-]+#[0-9]+)",
        r"|(?P<tracker>boost|bco|RT|deb|beo|fdo|GCC|bgo|bio|Kernel|K|bko|kde|blp|lp|Meego|bmo|",
        r"ITS|i|rh|bso|sf|bxc|Xamarin|bxo|obs|build|osc|lf|svg|debbugs)#(?P<id>[0-9]+)",
        r"|(?:fate|Fate|FATE)[ \t]*#[ \t]*(?P<fate>[0-9]+)",
        r")\b",
    ))
    .expect("built-in OBS tracker expressions are valid")
});

pub(super) fn changes(input: &[u8]) -> Result<BTreeSet<Issue>, Error> {
    let text = str::from_utf8(input)?;
    let mut issues = BTreeSet::new();
    for found in CHANGES_REF.captures_iter(text) {
        let (tracker, id) = if let Some(id) = found.name("bug_id") {
            ("bnc", id.as_str())
        } else if let Some(id) = found.name("cve") {
            ("cve", id.as_str())
        } else if let Some(id) = found.name("github") {
            ("gh", id.as_str())
        } else if let Some(id) = found.name("fate") {
            ("fate", id.as_str())
        } else {
            (canonical_tracker(&found["tracker"]), &found["id"])
        };
        issues.insert((tracker.to_owned(), id.to_owned()));
    }
    Ok(issues)
}

fn canonical_tracker(tracker: &str) -> &str {
    if ["boo", "bsc", "bnc"]
        .iter()
        .any(|alias| tracker.eq_ignore_ascii_case(alias))
    {
        return "bnc";
    }
    match tracker {
        "Kernel" | "K" => "bko",
        "blp" => "lp",
        "bxc" => "Xamarin",
        "github" => "gh",
        "Fate" | "FATE" => "fate",
        _ => tracker,
    }
}

pub(super) fn patchinfo(input: &[u8]) -> Result<BTreeSet<Issue>, Error> {
    let mut issues = BTreeSet::new();
    xml(input, "patchinfo", |tag, parent| match parent {
        Element::Root if tag.name().into_inner() == "issue" => {
            let [tracker, id] = attributes(tag, ["tracker", "id"])?;
            let tracker = required(tracker, "patchinfo issue has no tracker")?;
            let id = required(id, "patchinfo issue has no ID")?;
            issues.insert((
                canonical_tracker(tracker.trim()).to_owned(),
                id.trim().to_owned(),
            ));
            Ok(Element::Issue)
        }
        Element::Issue => Err(Error::Shape(
            "patchinfo issue cannot contain child elements",
        )),
        _ => {
            attributes(tag, [])?;
            Ok(Element::Other)
        }
    })?;
    Ok(issues)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct BinaryList {
    pub(super) project: Option<ProjectName>,
    pub(super) repository: Option<RepoName>,
    pub(super) arch: Option<String>,
    pub(super) binaries: Vec<Binary>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Binary {
    pub(super) name: String,
    pub(super) binaryarch: Option<String>,
    pub(super) arch: Option<String>,
    pub(super) project: Option<ProjectName>,
    pub(super) repository: Option<RepoName>,
    pub(super) package: Option<PackageName>,
}

pub(super) fn channel(input: &[u8]) -> Result<Vec<BinaryList>, Error> {
    let mut lists = Vec::new();
    xml(input, "channel", |tag, parent| {
        match (parent, tag.name().into_inner()) {
            (Element::Root, "binaries") => {
                let [project, repository, arch] =
                    attributes(tag, ["project", "repository", "arch"])?;
                lists.push(BinaryList {
                    project: project.map(ProjectName::try_from).transpose()?,
                    repository: repository.map(RepoName::try_from).transpose()?,
                    arch: arch.map(nonempty_arch).transpose()?,
                    binaries: Vec::new(),
                });
                Ok(Element::List)
            }
            (Element::List, "binary") => {
                let [name, binaryarch, arch, project, repository, package] = attributes(
                    tag,
                    [
                        "name",
                        "binaryarch",
                        "arch",
                        "project",
                        "repository",
                        "package",
                    ],
                )?;
                let list = lists
                    .last_mut()
                    .expect("binary list visited before its children");
                list.binaries.push(Binary {
                    name: required(name, "channel binary has no name")?,
                    binaryarch: binaryarch.map(nonempty_arch).transpose()?,
                    arch: arch.map(nonempty_arch).transpose()?,
                    project: project.map(ProjectName::try_from).transpose()?,
                    repository: repository.map(RepoName::try_from).transpose()?,
                    // OBS searches and stores the source package, not its multibuild flavor.
                    package: package
                        .as_deref()
                        .map(|pkg| {
                            let base = pkg.split_once(':').map_or(pkg, |(base, _)| base);
                            PackageName::try_from(base)
                        })
                        .transpose()?,
                });
                Ok(Element::Binary)
            }
            (Element::Root, "product" | "target" | "disabled") | (Element::Other, _) => {
                attributes(tag, [])?;
                Ok(Element::Other)
            }
            _ => Err(Error::Shape("invalid element in channel")),
        }
    })?;
    if lists.is_empty() || lists.iter().any(|list| list.binaries.is_empty()) {
        return Err(Error::Shape("channel requires binary entries"));
    }
    Ok(lists)
}

fn nonempty_arch(arch: String) -> Result<String, Error> {
    if arch.trim().is_empty() {
        Err(Error::Shape("empty channel architecture"))
    } else {
        Ok(arch)
    }
}

fn required(value: Option<String>, reason: &'static str) -> Result<String, Error> {
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or(Error::Shape(reason))
}

fn attributes<const N: usize>(
    tag: &BytesStart<'_>,
    keys: [&str; N],
) -> Result<[Option<String>; N], Error> {
    let mut selected = [const { None }; N];
    for attribute in tag.attributes() {
        let attribute = attribute.map_err(quick_xml::Error::from)?;
        let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
        if !value.chars().all(xml_character) {
            return Err(Error::Shape("invalid XML attribute character"));
        }
        if let Some(index) = keys
            .iter()
            .position(|key| *key == attribute.key.into_inner())
        {
            selected[index] = Some(value.into_owned());
        }
    }
    Ok(selected)
}

#[derive(Clone, Copy)]
enum Element {
    Root,
    List,
    Binary,
    Issue,
    Other,
}

fn xml(
    input: &[u8],
    root: &str,
    mut visit: impl FnMut(&BytesStart<'_>, Element) -> Result<Element, Error>,
) -> Result<(), Error> {
    let input = str::from_utf8(input)?;
    if !input.chars().all(xml_character) {
        return Err(Error::Shape("invalid XML character"));
    }
    let mut reader = Reader::from_str(input);
    reader.config_mut().check_comments = true;
    let mut stack = Vec::new();
    let mut seen_root = false;
    let mut seen_event = false;
    loop {
        let event = reader.read_event()?;
        match event {
            Event::Start(ref tag) | Event::Empty(ref tag) => {
                let element = if let Some(&parent) = stack.last() {
                    visit(tag, parent)?
                } else {
                    if seen_root || tag.name().into_inner() != root {
                        return Err(Error::Shape("unexpected XML document root"));
                    }
                    attributes(tag, [])?;
                    seen_root = true;
                    Element::Root
                };
                if matches!(event, Event::Start(_)) {
                    if stack.len() == 64 {
                        return Err(Error::Shape("source XML is nested too deeply"));
                    }
                    stack.push(element);
                }
            }
            Event::End(_) if stack.pop().is_none() => {
                return Err(Error::Shape("unmatched XML closing tag"));
            }
            Event::End(_) => {}
            Event::Text(text) if !text.contains("]]>") => {
                if !matches!(stack.last(), Some(Element::Issue | Element::Other))
                    && !text.bytes().all(xml_space)
                {
                    return Err(Error::Shape("unexpected XML text"));
                }
            }
            Event::CData(_) if matches!(stack.last(), Some(Element::Issue | Element::Other)) => {}
            Event::GeneralRef(reference)
                if matches!(stack.last(), Some(Element::Issue | Element::Other)) =>
            {
                if !reference.resolve_char_ref()?.is_some_and(xml_character)
                    && escape::resolve_xml_entity(&reference).is_none()
                {
                    return Err(Error::Shape("unknown XML character reference"));
                }
            }
            Event::Decl(_) if !seen_event => {}
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof if seen_root && stack.is_empty() => return Ok(()),
            Event::Eof => return Err(Error::Shape("incomplete XML document")),
            _ => return Err(Error::Shape("unexpected XML markup")),
        }
        seen_event = true;
    }
}

fn xml_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn xml_character(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r') || (ch >= ' ' && !matches!(ch, '\u{fffe}' | '\u{ffff}'))
}
