//! Strict codec for OBS `<services>` definitions without rewriting their original bytes.

use std::fmt;
use std::str;

use quick_xml::events::{BytesDecl, BytesStart, Event};
use quick_xml::{Reader, XmlVersion, escape};
use thiserror::Error;

use crate::service::{
    InvalidServiceMode, MAX_SERVICE_BYTES, MAX_SERVICE_PARAMS, MAX_SERVICE_STEPS, ServiceMode,
    ServiceParam, ServicePlan, ServicePlanError, ServiceStep,
};
use crate::types::ProjectName;

use super::is_xml_character;

/// A validated service definition and its original `_service` XML bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Services<'xml> {
    raw: &'xml [u8],
    plan: ServicePlan,
}

impl fmt::Debug for Services<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Services")
            .field("plan", &self.plan)
            .finish_non_exhaustive()
    }
}

impl<'xml> Services<'xml> {
    /// Reads one UTF-8 document, retaining its exact original bytes and declaration order.
    ///
    /// The grammar admits at most three nested elements (`services/service/param`).
    /// Only XML's predefined and numeric character references are interpreted.
    ///
    /// # Errors
    ///
    /// Rejects unknown fields, malformed XML, DTDs, unsupported steps and oversized
    /// definitions.
    pub fn parse(raw: &'xml [u8]) -> Result<Self, ServicesError> {
        Self::parse_definition(raw, None)
    }

    fn parse_definition(
        raw: &'xml [u8],
        links: Option<&mut Vec<ProjectServiceLink>>,
    ) -> Result<Self, ServicesError> {
        if raw.len() > MAX_SERVICE_BYTES {
            return Err(ServicesError::DocumentTooLarge);
        }
        let input = str::from_utf8(raw).map_err(|_| ServicesError::InvalidUtf8)?;
        if let Some((offset, _)) = input.char_indices().find(|&(_, ch)| !is_xml_character(ch)) {
            return Err(ServicesError::Malformed {
                offset: offset as u64,
            });
        }
        let plan = Parser::new(input).parse(links)?;
        Ok(Self { raw, plan })
    }

    /// Returns the source bytes for storage, including formatting and any XML declaration.
    #[must_use]
    pub fn raw(&self) -> &'xml [u8] {
        self.raw
    }

    /// Returns the parsed plan separately from the original source bytes.
    #[must_use]
    pub fn plan(&self) -> &ServicePlan {
        &self.plan
    }

    /// Takes the parsed plan, for example to assemble an inherited definition.
    #[must_use]
    pub fn into_plan(self) -> ServicePlan {
        self.plan
    }
}

/// One project reference, not an executable step. Repeated links retain their order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectServiceLink {
    /// Project whose definition should be resolved by the source service.
    pub project: ProjectName,
    /// Number of local steps preceding this link, including unselected modes.
    pub preceding_steps: usize,
}

/// Project `_service` document before authorization and inheritance resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectServices<'xml> {
    local: Services<'xml>,
    links: Vec<ProjectServiceLink>,
}

impl<'xml> ProjectServices<'xml> {
    /// Reads project definitions, allowing up to 64 links in addition to local steps.
    ///
    /// # Errors
    /// Rejects steps outside the approved program contracts, malformed links, and
    /// oversized documents.
    pub fn parse(raw: &'xml [u8]) -> Result<Self, ServicesError> {
        let mut links = Vec::new();
        let local = Services::parse_definition(raw, Some(&mut links))?;
        Ok(Self { local, links })
    }

    /// Original bytes including link placement, formatting and comments.
    #[must_use]
    pub fn raw(&self) -> &'xml [u8] {
        self.local.raw()
    }

    /// Only the steps declared by this project, not the resolved execution plan.
    #[must_use]
    pub fn local_plan(&self) -> &ServicePlan {
        self.local.plan()
    }

    /// References in declaration order, without deduplication or traversal.
    #[must_use]
    pub fn links(&self) -> &[ProjectServiceLink] {
        &self.links
    }
}

/// Writes an ordered plan as a new OBS `<services>` document.
///
/// To return a stored definition unchanged, use [`Services::raw`] instead.
///
/// # Errors
///
/// Rejects a plan whose XML representation exceeds the document byte limit.
pub fn to_xml(plan: &ServicePlan) -> Result<String, ServicesError> {
    if plan.steps().is_empty() {
        return Ok("<services/>\n".to_owned());
    }
    let mut xml = String::from("<services>\n");
    for step in plan.steps() {
        xml.push_str("  <service name=\"");
        xml.push_str(step.name.as_str());
        xml.push('"');
        if let Some(mode) = step.mode.as_attribute() {
            xml.push_str(" mode=\"");
            xml.push_str(mode);
            xml.push('"');
        }
        if step.params.is_empty() {
            xml.push_str("/>\n");
            continue;
        }
        xml.push_str(">\n");
        for param in &step.params {
            xml.push_str("    <param name=\"");
            xml.push_str(&escape::escape(&param.name));
            xml.push_str("\">");
            // Literal CR would be normalized to LF when read back as XML text.
            for text in param.value.split_inclusive('\r') {
                if let Some(text) = text.strip_suffix('\r') {
                    xml.push_str(&escape::escape(text));
                    xml.push_str("&#13;");
                } else {
                    xml.push_str(&escape::escape(text));
                }
                if xml.len() > MAX_SERVICE_BYTES {
                    return Err(ServicesError::DocumentTooLarge);
                }
            }
            xml.push_str("</param>\n");
            if xml.len() > MAX_SERVICE_BYTES {
                return Err(ServicesError::DocumentTooLarge);
            }
        }
        xml.push_str("  </service>\n");
    }
    xml.push_str("</services>\n");
    if xml.len() > MAX_SERVICE_BYTES {
        return Err(ServicesError::DocumentTooLarge);
    }
    Ok(xml)
}

/// Failure to decode or encode a source service definition.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ServicesError {
    /// A project definition has too many links to other definitions.
    #[error("project service XML exceeds {MAX_SERVICE_LINKS} links")]
    TooManyLinks,
    /// The original or newly encoded document exceeds the byte limit.
    #[error("source service XML exceeds {MAX_SERVICE_BYTES} bytes")]
    DocumentTooLarge,
    /// The input was not UTF-8.
    #[error("source service XML must be UTF-8")]
    InvalidUtf8,
    /// The document uses DTDs, which are not accepted.
    #[error("DTDs are not allowed in source service XML")]
    Dtd,
    /// A token is malformed or is outside the accepted XML grammar.
    #[error("invalid source service XML at byte {offset}")]
    Malformed {
        /// Byte position without reflecting untrusted input.
        offset: u64,
    },
    /// An invalid mode was present on a service.
    #[error("source service {position}: {source}")]
    Mode {
        /// One-based service position.
        position: usize,
        /// Why the mode is not accepted.
        source: InvalidServiceMode,
    },
    /// Parsed steps failed source service plan validation.
    #[error(transparent)]
    Plan(#[from] ServicePlanError),
}

const MAX_SERVICE_LINKS: usize = 64;

struct Parser<'xml> {
    reader: Reader<&'xml [u8]>,
    parameters: usize,
}

impl<'xml> Parser<'xml> {
    fn new(input: &'xml str) -> Self {
        let mut reader = Reader::from_str(input);
        reader.config_mut().enable_all_checks(true);
        reader.config_mut().expand_empty_elements = true;
        Self {
            reader,
            parameters: 0,
        }
    }

    fn parse(
        mut self,
        mut links: Option<&mut Vec<ProjectServiceLink>>,
    ) -> Result<ServicePlan, ServicesError> {
        let mut event = self.event()?;
        if let Event::Decl(decl) = &event {
            if !valid_declaration(decl) {
                return Err(self.malformed());
            }
            event = self.event()?;
        }
        let Event::Start(root) = self.skip_space(event)? else {
            return Err(self.malformed());
        };
        if root.name().as_ref() != "services" || root.attributes().next().is_some() {
            return Err(self.malformed());
        }
        let mut steps = Vec::new();
        loop {
            match self.structural_event()? {
                Event::Start(service) if service.name().as_ref() == "service" => {
                    if steps.len() == MAX_SERVICE_STEPS {
                        return Err(ServicePlanError::TooManySteps.into());
                    }
                    steps.push(self.step(&service, steps.len() + 1)?);
                }
                Event::Start(link) if link.name().as_ref() == "link" => {
                    let links = links.as_deref_mut().ok_or_else(|| self.malformed())?;
                    if links.len() == MAX_SERVICE_LINKS {
                        return Err(ServicesError::TooManyLinks);
                    }
                    let project = self.single_attribute(&link, "project")?;
                    let project = ProjectName::try_from(project).map_err(|_| self.malformed())?;
                    if !matches!(self.structural_event()?, Event::End(_)) {
                        return Err(self.malformed());
                    }
                    links.push(ProjectServiceLink {
                        project,
                        preceding_steps: steps.len(),
                    });
                }
                Event::End(_) => break,
                _ => return Err(self.malformed()),
            }
        }
        if !matches!(self.structural_event()?, Event::Eof) {
            return Err(self.malformed());
        }
        if links.is_some() {
            Ok(ServicePlan::from_project_steps(steps)?)
        } else {
            Ok(ServicePlan::new(steps)?)
        }
    }

    fn step(
        &mut self,
        tag: &BytesStart<'_>,
        position: usize,
    ) -> Result<ServiceStep, ServicesError> {
        let mut name = None;
        let mut mode = ServiceMode::default();
        for attr in tag.attributes() {
            let attr = attr.map_err(|_| self.malformed())?;
            if !separated_attribute(tag, attr.key.as_ref()) || attr.value.contains('<') {
                return Err(self.malformed());
            }
            let value = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|_| self.malformed())?;
            match attr.key.as_ref() {
                "name" => name = Some(value.parse().map_err(|_| self.malformed())?),
                "mode" => {
                    mode = value
                        .parse()
                        .map_err(|source| ServicesError::Mode { position, source })?;
                }
                _ => return Err(self.malformed()),
            }
        }
        let name = name.ok_or_else(|| self.malformed())?;
        let mut params = Vec::new();
        loop {
            match self.structural_event()? {
                Event::Start(param) if param.name().as_ref() == "param" => {
                    self.parameters += 1;
                    if self.parameters > MAX_SERVICE_PARAMS {
                        return Err(ServicePlanError::TooManyParameters.into());
                    }
                    params.push(self.param(&param)?);
                }
                Event::End(_) => return Ok(ServiceStep { name, mode, params }),
                _ => return Err(self.malformed()),
            }
        }
    }

    fn single_attribute(&self, tag: &BytesStart<'_>, key: &str) -> Result<String, ServicesError> {
        let mut attrs = tag.attributes();
        let Some(Ok(attr)) = attrs.next() else {
            return Err(self.malformed());
        };
        if attr.key.as_ref() != key
            || !separated_attribute(tag, attr.key.as_ref())
            || attr.value.contains('<')
            || attrs.next().is_some()
        {
            return Err(self.malformed());
        }
        Ok(attr
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| self.malformed())?
            .into_owned())
    }

    fn param(&mut self, tag: &BytesStart<'_>) -> Result<ServiceParam, ServicesError> {
        let name = self.single_attribute(tag, "name")?;
        let mut value = String::new();
        loop {
            match self.event()? {
                Event::Text(text) if !text.contains("]]>") => value.push_str(&text.xml10_content()),
                Event::CData(text) => value.push_str(&text.xml10_content()),
                Event::GeneralRef(reference) => {
                    if let Some(ch) = reference.resolve_char_ref().map_err(|_| self.malformed())?
                        && is_xml_character(ch)
                    {
                        value.push(ch);
                    } else if let Some(resolved) = escape::resolve_xml_entity(&reference) {
                        value.push_str(resolved);
                    } else {
                        return Err(self.malformed());
                    }
                }
                Event::Comment(_) | Event::PI(_) => {}
                Event::End(_) => return Ok(ServiceParam { name, value }),
                _ => return Err(self.malformed()),
            }
        }
    }

    fn event(&mut self) -> Result<Event<'xml>, ServicesError> {
        match self.reader.read_event() {
            Ok(Event::DocType(_)) => Err(ServicesError::Dtd),
            // No processing instruction may use the reserved XML target.
            Ok(Event::PI(pi)) if pi.target().eq_ignore_ascii_case("xml") => Err(self.malformed()),
            Ok(event) => Ok(event),
            Err(_) => Err(ServicesError::Malformed {
                offset: self.reader.error_position(),
            }),
        }
    }

    fn structural_event(&mut self) -> Result<Event<'xml>, ServicesError> {
        let event = self.event()?;
        self.skip_space(event)
    }

    fn skip_space(&mut self, mut event: Event<'xml>) -> Result<Event<'xml>, ServicesError> {
        loop {
            match event {
                Event::Comment(_) | Event::PI(_) => {}
                Event::Text(text) if text.bytes().all(xml_space) => {}
                _ => return Ok(event),
            }
            event = self.event()?;
        }
    }

    fn malformed(&self) -> ServicesError {
        ServicesError::Malformed {
            offset: self.reader.buffer_position(),
        }
    }
}

fn valid_declaration(decl: &BytesDecl<'_>) -> bool {
    let tag = BytesStart::from_content(decl.as_ref(), 3);
    let mut attrs = tag.attributes();
    let Some(Ok(version)) = attrs.next() else {
        return false;
    };
    if version.key.as_ref() != "version"
        || !separated_attribute(&tag, version.key.as_ref())
        || version.value != "1.0"
    {
        return false;
    }
    let mut next = attrs.next();
    if let Some(Ok(attr)) = &next
        && attr.key.as_ref() == "encoding"
    {
        if !separated_attribute(&tag, attr.key.as_ref())
            || !attr.value.eq_ignore_ascii_case("UTF-8")
        {
            return false;
        }
        next = attrs.next();
    }
    match next {
        None => true,
        Some(Ok(attr)) => {
            attr.key.as_ref() == "standalone"
                && separated_attribute(&tag, attr.key.as_ref())
                && matches!(attr.value.as_ref(), "yes" | "no")
                && attrs.next().is_none()
        }
        Some(Err(_)) => false,
    }
}

fn separated_attribute(tag: &BytesStart<'_>, key: &str) -> bool {
    // quick-xml keys are slices into the original tag; its iterator also accepts
    // adjacent attributes with no separator, which XML does not allow.
    let tag: &str = tag.as_ref();
    key.as_ptr()
        .addr()
        .checked_sub(tag.as_ptr().addr())
        .and_then(|start| start.checked_sub(1))
        .and_then(|before| tag.as_bytes().get(before))
        .copied()
        .is_some_and(xml_space)
}

fn xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}
