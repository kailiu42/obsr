//! Scoped check rules and conditional edits of current metadata.

use std::fmt;
use std::ops::Range;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use reqwest::header::{ETAG, HeaderMap, HeaderValue, IF_MATCH};
use reqwest::{Method, Response, StatusCode};
use thiserror::Error;

use super::Remote;
use super::source::{MetaRead, MetaTarget};
use crate::api::{ApiError, RequestBody};

/// A check rule's exact scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scope<'a> {
    pub repository: Option<&'a str>,
    pub arch: Option<&'a str>,
}

/// An explicit check decision, also used for the effective state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckState {
    Enable,
    Disable,
}

impl CheckState {
    fn tag(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

impl fmt::Display for CheckState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

/// The owner of a rule, or the default when no rule matches.
#[derive(Debug, Clone, Copy)]
pub enum Layer {
    Project,
    Package,
    Composition,
    Default,
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Project => "project",
            Self::Package => "package",
            Self::Composition => "composition package",
            Self::Default => "default",
        })
    }
}

/// A check-rule request or edit that could not be completed safely.
#[derive(Debug, Error)]
pub enum CheckError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error("invalid check metadata XML: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("check metadata must be UTF-8")]
    Encoding(#[from] std::string::FromUtf8Error),
    #[error("invalid check metadata document")]
    Document,
    #[error("metadata does not identify the requested target; refusing to follow a link")]
    Identity,
    #[error("duplicate check rules for the same scope; resolve them before writing")]
    Duplicate,
    #[error("check edit requires one strong ETag from the current target; no update sent")]
    Validator,
    #[error("check metadata changed on the server; reread the rules before editing")]
    Conflict,
}

#[derive(Debug, Clone, Copy)]
enum Target<'a> {
    Project(&'a str),
    Package(&'a str, &'a str),
    Composition(&'a str, &'a str),
}

impl Target<'_> {
    fn layer(self) -> Layer {
        match self {
            Self::Project(_) => Layer::Project,
            Self::Package(..) => Layer::Package,
            Self::Composition(..) => Layer::Composition,
        }
    }

    fn root(self) -> &'static str {
        match self {
            Self::Project(_) => "project",
            Self::Package(..) => "package",
            Self::Composition(..) => "check",
        }
    }

    fn verify(self, attrs: &Attrs) -> Result<(), CheckError> {
        let matches = match self {
            Self::Project(project) => attrs.name.as_deref() == Some(project),
            Self::Package(project, package) => {
                attrs.name.as_deref() == Some(package) && attrs.project.as_deref() == Some(project)
            }
            // This resource is already bound to the logical target by the API path.
            Self::Composition(..) => true,
        };
        if matches {
            Ok(())
        } else {
            Err(CheckError::Identity)
        }
    }
}

fn target_url(remote: &Remote<'_>, target: Target<'_>) -> Result<url::Url, ApiError> {
    let path: &[&str] = match target {
        Target::Project(project) => &["source", project, "_meta"],
        Target::Package(project, package) => &["source", project, package, "_meta"],
        Target::Composition(project, package) => &["source", project, "_yocto", "check", package],
    };
    remote.base.join(path, &[])
}

/// Check rules from one current target, with its own conditional-write validator.
pub struct CheckRules<'remote, 'target, 'client> {
    remote: &'remote Remote<'client>,
    target: Target<'target>,
    tag: Option<HeaderValue>,
    document: Document,
    baseline: Option<Document>,
}

impl<'client> Remote<'client> {
    /// Fetch project or package check rules without following metadata links.
    ///
    /// # Errors
    ///
    /// Returns an error if the target is inaccessible, mismatched, or returns invalid XML.
    pub async fn check_rules<'remote, 'target>(
        &'remote self,
        project: &'target str,
        package: Option<&'target str>,
    ) -> Result<CheckRules<'remote, 'target, 'client>, CheckError> {
        let (target, response) = if let Some(package) = package {
            match self
                .meta_get(MetaTarget::Package(project, package), MetaRead::default())
                .await
            {
                Ok(response) => (Target::Package(project, package), response),
                // Ordinary metadata checks exact source-package ownership. Only its
                // typed absence can lead to the composition's logical-package API,
                // which independently checks ownership by current plans or saved rules.
                Err(ApiError::Http {
                    code: StatusCode::NOT_FOUND,
                    ref error_code,
                    ref status,
                    ..
                }) if error_code
                    .as_deref()
                    .or_else(|| status.as_ref().map(|status| status.code.as_str()))
                    == Some("unknown_package") =>
                {
                    let response = self
                        .send(
                            Method::GET,
                            &["source", project, "_yocto", "check", package],
                            &[],
                            RequestBody::Empty,
                        )
                        .await?;
                    (Target::Composition(project, package), response)
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            let response = self
                .meta_get(MetaTarget::Project(project), MetaRead::default())
                .await?;
            (Target::Project(project), response)
        };
        if response.url() != &target_url(self, target)? {
            return Err(CheckError::Identity);
        }
        let tag = strong_tag(response.headers());
        Ok(CheckRules {
            remote: self,
            target,
            tag,
            document: Document::read(target, response).await?,
            baseline: None,
        })
    }
}

impl CheckRules<'_, '_, '_> {
    /// Iterate explicit rules of the requested target in wire order.
    pub fn rules(&self) -> impl Iterator<Item = (Layer, CheckState, Scope<'_>)> {
        self.document
            .rules
            .iter()
            .map(|rule| (self.target.layer(), rule.state, rule.scope()))
    }

    /// Resolve the target, then the project baseline if needed, then the enabled default.
    ///
    /// # Errors
    ///
    /// Returns an error if a needed project baseline cannot be read.
    pub async fn resolve(
        &mut self,
        repo: &str,
        arch: &str,
    ) -> Result<(Layer, CheckState, Scope<'_>), CheckError> {
        if let Some(rule) = self.document.resolve(repo, arch) {
            return Ok((self.target.layer(), rule.state, rule.scope()));
        }
        if let Target::Package(project, _) | Target::Composition(project, _) = self.target {
            if self.baseline.is_none() {
                let response = self
                    .remote
                    .meta_get(MetaTarget::Project(project), MetaRead::default())
                    .await?;
                self.baseline = Some(Document::read(Target::Project(project), response).await?);
            }
            if let Some(rule) = self
                .baseline
                .as_ref()
                .and_then(|doc| doc.resolve(repo, arch))
            {
                return Ok((Layer::Project, rule.state, rule.scope()));
            }
        }
        Ok((Layer::Default, CheckState::Enable, Scope::default()))
    }

    /// Set or remove the exact scope using the validator of this target's GET.
    ///
    /// # Errors
    ///
    /// Returns an error for duplicate scopes, absent or invalid validators, or a failed PUT.
    pub async fn write(
        self,
        scope: Scope<'_>,
        state: Option<CheckState>,
    ) -> Result<(), CheckError> {
        let Some(body) = self.document.edit(self.target, scope, state)? else {
            return Ok(());
        };
        let url = target_url(self.remote, self.target)?;
        let mut headers = HeaderMap::new();
        headers.insert(IF_MATCH, self.tag.ok_or(CheckError::Validator)?);
        match self
            .remote
            .client
            .send_once(Method::PUT, url, &headers, &RequestBody::bytes(body))
            .await
        {
            Ok(_) => Ok(()),
            Err(ApiError::Http {
                code: StatusCode::PRECONDITION_FAILED,
                ..
            }) => Err(CheckError::Conflict),
            Err(error) => Err(error.into()),
        }
    }
}

fn strong_tag(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut tags = headers.get_all(ETAG).iter();
    let tag = tags.next()?;
    let Some((&b'"', inner)) = tag.as_bytes().split_first() else {
        return None;
    };
    let Some((&b'"', inner)) = inner.split_last() else {
        return None;
    };
    (tags.next().is_none()
        && inner
            .iter()
            .all(|&byte| matches!(byte, b'!' | b'#'..=b'~' | 0x80..=0xff)))
    .then(|| tag.clone())
}

#[derive(Default)]
struct Attrs {
    name: Option<String>,
    project: Option<String>,
    repository: Option<String>,
    arch: Option<String>,
    namespaced: bool,
    any: bool,
}

impl Attrs {
    fn read(tag: &BytesStart<'_>) -> Result<Self, CheckError> {
        let mut attrs = Self::default();
        for attribute in tag.attributes() {
            let attribute = attribute.map_err(quick_xml::Error::from)?;
            attrs.any = true;
            let key = attribute.key.as_ref();
            let dest = match key {
                "name" => &mut attrs.name,
                "project" => &mut attrs.project,
                "repository" => &mut attrs.repository,
                "arch" => &mut attrs.arch,
                "xmlns" => {
                    attrs.namespaced = !attribute.value.is_empty();
                    continue;
                }
                _ => continue,
            };
            *dest = Some(
                attribute
                    .normalized_value(XmlVersion::Implicit1_0)?
                    .into_owned(),
            );
        }
        Ok(attrs)
    }
}

struct Rule {
    state: CheckState,
    attrs: Attrs,
    span: Range<usize>,
    close: Option<usize>,
}

impl Rule {
    fn scope(&self) -> Scope<'_> {
        Scope {
            repository: self.attrs.repository.as_deref(),
            arch: self.attrs.arch.as_deref(),
        }
    }
}

struct Element {
    start: usize,
    content: usize,
    close: usize,
    end: usize,
    attributes: bool,
}

impl Element {
    fn open(start: usize, end: usize, empty: bool, attributes: bool) -> Self {
        Self {
            start,
            content: end,
            close: if empty { end - 2 } else { end },
            end,
            attributes,
        }
    }

    fn finish(&mut self, close: usize, end: usize) {
        self.close = close;
        self.end = end;
    }

    fn insert(&self, xml: &mut String, tag: &str, child: &str) {
        if self.close < self.content {
            xml.replace_range(self.close..self.end, &format!(">{child}</{tag}>"));
        } else {
            xml.insert_str(self.close, child);
        }
    }
}

struct Document {
    xml: String,
    root: Element,
    check: Option<Element>,
    rules: Vec<Rule>,
}

impl Document {
    async fn read(target: Target<'_>, response: Response) -> Result<Self, CheckError> {
        let bytes = response.bytes().await.map_err(ApiError::from)?;
        let xml = String::from_utf8(bytes.to_vec())?;
        let body = xml.strip_prefix('\u{feff}').unwrap_or(&xml);
        let offset = xml.len() - body.len();
        let mut reader = Reader::from_str(body);
        let mut root = None;
        let mut check: Option<Element> = None;
        let mut depth = 0;
        let mut check_depth = None;
        let mut rules: Vec<Rule> = Vec::new();
        let mut open_rule = false;
        loop {
            let start = offset + reader.buffer_position() as usize;
            let event = reader.read_event()?;
            let end = offset + reader.buffer_position() as usize;
            match event {
                Event::Start(ref tag) | Event::Empty(ref tag) => {
                    let empty = matches!(event, Event::Empty(_));
                    let attrs = Attrs::read(tag)?;
                    let qname = tag.name();
                    let name = qname.as_ref();
                    if depth == 0 {
                        if root.is_some() || name != target.root() || attrs.namespaced {
                            return Err(CheckError::Document);
                        }
                        target.verify(&attrs)?;
                        root = Some(Element::open(start, end, empty, attrs.any));
                        if !empty && matches!(target, Target::Composition(..)) {
                            check_depth = Some(1);
                        }
                    } else if depth == 1
                        && !matches!(target, Target::Composition(..))
                        && name == "check"
                        && !attrs.namespaced
                    {
                        if check.is_some() {
                            return Err(CheckError::Document);
                        }
                        check = Some(Element::open(start, end, empty, attrs.any));
                        check_depth = (!empty).then_some(2);
                    } else if check_depth == Some(depth) && !attrs.namespaced {
                        let state = match name {
                            "enable" => Some(CheckState::Enable),
                            "disable" => Some(CheckState::Disable),
                            _ => None,
                        };
                        if let Some(state) = state {
                            rules.push(Rule {
                                state,
                                attrs,
                                span: start..end,
                                close: None,
                            });
                            open_rule = !empty;
                        }
                    }
                    depth += usize::from(!empty);
                }
                Event::End(_) if depth > 0 => {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(root) = &mut root {
                            root.finish(start, end);
                        }
                    } else if check_depth == Some(depth) && open_rule {
                        if let Some(rule) = rules.last_mut() {
                            rule.span.end = end;
                            rule.close = Some(start + 2);
                        }
                        open_rule = false;
                    } else if check_depth == Some(depth + 1) {
                        if let Some(check) = &mut check {
                            check.finish(start, end);
                        }
                        check_depth = None;
                    }
                }
                Event::Decl(_) if start == offset => {}
                Event::Comment(_) | Event::PI(_) => {}
                Event::Text(text)
                    if depth > 0 || text.trim_matches([' ', '\t', '\r', '\n']).is_empty() => {}
                Event::GeneralRef(reference) if depth > 0 => {
                    if reference.resolve_char_ref()?.is_none()
                        && quick_xml::escape::resolve_xml_entity(&reference).is_none()
                    {
                        return Err(CheckError::Document);
                    }
                }
                Event::CData(_) if depth > 0 => {}
                Event::Eof if depth == 0 => break,
                _ => return Err(CheckError::Document),
            }
        }
        Ok(Self {
            xml,
            root: root.ok_or(CheckError::Document)?,
            check,
            rules,
        })
    }

    fn resolve(&self, repo: &str, arch: &str) -> Option<&Rule> {
        self.rules
            .iter()
            .filter_map(|rule| {
                let scope = rule.scope();
                if scope.repository.is_some_and(|value| value != repo)
                    || scope.arch.is_some_and(|value| value != arch)
                {
                    return None;
                }
                let rank =
                    2 * u8::from(scope.repository.is_some()) + u8::from(scope.arch.is_some());
                Some((rank, rule.state, rule))
            })
            .max_by_key(|&(rank, state, _)| (rank, state))
            .map(|(_, _, rule)| rule)
    }

    fn edit(
        self,
        target: Target<'_>,
        scope: Scope<'_>,
        state: Option<CheckState>,
    ) -> Result<Option<Vec<u8>>, CheckError> {
        let mut seen = std::collections::HashSet::new();
        for rule in &self.rules {
            let scope = rule.scope();
            if !seen.insert((scope.repository, scope.arch)) {
                return Err(CheckError::Duplicate);
            }
        }
        let existing = self.rules.iter().find(|rule| rule.scope() == scope);
        let mut xml = self.xml;
        let composition = matches!(target, Target::Composition(..));
        match (existing, state) {
            (Some(rule), Some(state)) if state != rule.state => {
                let len = rule.state.tag().len();
                if let Some(close) = rule.close {
                    xml.replace_range(close..close + len, state.tag());
                }
                let name = rule.span.start + 1;
                xml.replace_range(name..name + len, state.tag());
            }
            (Some(rule), None) => {
                let container = if composition {
                    self.root
                } else {
                    self.check.ok_or(CheckError::Document)?
                };
                if !container.attributes
                    && xml[container.content..rule.span.start].trim().is_empty()
                    && xml[rule.span.end..container.close].trim().is_empty()
                {
                    let replacement = if composition { "<check/>" } else { "" };
                    xml.replace_range(container.start..container.end, replacement);
                } else {
                    xml.replace_range(rule.span.clone(), "");
                }
            }
            (None, Some(state)) => {
                let mut rule = format!("<{}", state.tag());
                for (name, value) in [("repository", scope.repository), ("arch", scope.arch)] {
                    if let Some(value) = value {
                        rule.push_str(&format!(" {name}=\"{}\"", quick_xml::escape::escape(value)));
                    }
                }
                rule.push_str("/>");
                if composition {
                    self.root.insert(&mut xml, "check", &rule);
                } else if let Some(check) = self.check {
                    check.insert(&mut xml, "check", &rule);
                } else {
                    self.root
                        .insert(&mut xml, target.root(), &format!("<check>{rule}</check>"));
                }
            }
            _ => return Ok(None),
        }
        Ok(Some(xml.into_bytes()))
    }
}
