//! Ordered loopback HTTP fixtures and XML comparison for osc compatibility tests.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use reqwest::header::{HeaderName, HeaderValue};
use url::Url;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// One expected HTTP exchange. Query keys are unordered; repeated values retain their order.
#[derive(Debug)]
pub struct ScriptedStep {
    method: String,
    target: Url,
    body: Vec<u8>,
    headers: Vec<(HeaderName, HeaderValue)>,
    xml_body: bool,
    optional: bool,
    response: ResponseTemplate,
}

impl ScriptedStep {
    /// Match a relative request target and return the given status and bytes.
    ///
    /// # Panics
    ///
    /// Panics if `target` does not start with a single `/` or contains invalid URL syntax.
    pub fn new(method: &str, target: &str, status: u16, response: impl AsRef<[u8]>) -> Self {
        assert!(
            target.starts_with('/') && !target.starts_with("//"),
            "invalid scripted request target {target:?}"
        );
        Self {
            method: method.into(),
            target: Url::parse(&format!("http://localhost{target}")).expect("scripted request URL"),
            body: Vec::new(),
            headers: Vec::new(),
            xml_body: false,
            optional: false,
            response: ResponseTemplate::new(status)
                .set_body_raw(response.as_ref(), "application/xml"),
        }
    }

    /// Require an exact body, or equivalent well-formed XML if `xml` is set.
    pub fn with_body(mut self, body: impl AsRef<[u8]>, xml: bool) -> Self {
        self.body = body.as_ref().to_vec();
        self.xml_body = xml;
        self
    }

    /// Require a particular request header value without exposing it in diagnostics.
    ///
    /// # Panics
    ///
    /// Panics if the header name or value is invalid.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        let name = HeaderName::from_bytes(name.as_bytes()).expect("scripted request header name");
        let mut value = HeaderValue::from_str(value).expect("scripted request header value");
        value.set_sensitive(true);
        self.headers.push((name, value));
        self
    }

    /// Set a response header for this exchange.
    ///
    /// # Panics
    ///
    /// Panics if the header name or value is invalid.
    pub fn with_response_header(mut self, name: &str, value: &str) -> Self {
        self.response = self.response.insert_header(name, value);
        self
    }

    /// Allow a known redundant GET to be skipped by either client.
    ///
    /// # Panics
    ///
    /// Panics for methods other than GET so that writes are never optional.
    pub fn optional(mut self) -> Self {
        assert_eq!(
            self.method, "GET",
            "only read-only exchanges can be skipped"
        );
        self.optional = true;
        self
    }

    fn matches(&self, request: &Request) -> bool {
        request.method.as_str() == self.method
            && request.url.path() == self.target.path()
            && (request.url.query() == self.target.query()
                || query_pairs(&request.url) == query_pairs(&self.target))
            && self
                .headers
                .iter()
                .all(|(name, value)| request.headers.get(name) == Some(value))
            && (request.body == self.body
                || (self.xml_body && xml_equal(&request.body, &self.body)))
    }

    fn description(&self) -> String {
        format!(
            "{} {} {:?} with headers {:?}",
            self.method,
            &self.target[url::Position::BeforePath..],
            String::from_utf8_lossy(&self.body),
            self.headers
                .iter()
                .map(|(name, _)| name)
                .collect::<Vec<_>>(),
        )
    }
}

fn query_pairs(url: &Url) -> Vec<(std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)> {
    let mut pairs: Vec<_> = url.query_pairs().collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

#[derive(Debug)]
struct Script {
    pending: VecDeque<ScriptedStep>,
    unmatched: Vec<String>,
}

struct Responder(Arc<Mutex<Script>>);

impl Respond for Responder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut script = self.0.lock().expect("scripted HTTP state");
        while let Some(next) = script.pending.front() {
            if next.matches(request) {
                return script
                    .pending
                    .pop_front()
                    .expect("matched request")
                    .response;
            }
            if !next.optional {
                break;
            }
            script.pending.pop_front();
        }
        let expected = script.pending.front().map(ScriptedStep::description);
        script.unmatched.push(format!(
            "unexpected {} {} {:?}; next request: {expected:?}",
            request.method,
            &request.url[url::Position::BeforePath..],
            String::from_utf8_lossy(&request.body),
        ));
        ResponseTemplate::new(418)
    }
}

/// An isolated server that consumes a finite HTTP script in order.
pub struct ScriptedServer {
    server: MockServer,
    script: Arc<Mutex<Script>>,
}

impl ScriptedServer {
    /// Start listening on a free loopback port and install all scripted exchanges.
    pub async fn start(steps: impl IntoIterator<Item = ScriptedStep>) -> Self {
        let server = MockServer::start().await;
        let script = Arc::new(Mutex::new(Script {
            pending: steps.into_iter().collect(),
            unmatched: Vec::new(),
        }));
        Mock::given(|_: &Request| true)
            .respond_with(Responder(Arc::clone(&script)))
            .mount(&server)
            .await;
        Self { server, script }
    }

    /// The loopback server's API URL.
    pub fn uri(&self) -> String {
        self.server.uri()
    }

    /// Check that there were no unexpected requests and all required ones were consumed.
    ///
    /// # Errors
    ///
    /// Reports each unexpected request and each missing required exchange.
    pub fn verify(&self) -> Result<(), String> {
        let script = self.script.lock().expect("scripted HTTP state");
        let mut errors = script.unmatched.clone();
        errors.extend(
            script
                .pending
                .iter()
                .filter(|step| !step.optional)
                .map(|step| format!("missing {}", step.description())),
        );
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum XmlToken {
    Start(String, Vec<(String, String)>),
    Text(String),
    End,
}

fn opening_tag(tag: &BytesStart<'_>) -> Option<XmlToken> {
    let mut attrs = tag
        .attributes()
        .map(|attr| {
            let attr = attr.ok()?;
            let value = attr.normalized_value(XmlVersion::Implicit1_0).ok()?;
            Some((attr.key.into_inner().to_owned(), value.into_owned()))
        })
        .collect::<Option<Vec<_>>>()?;
    attrs.sort_unstable();
    Some(XmlToken::Start(tag.name().into_inner().to_owned(), attrs))
}

fn flush_text(text: &mut String, tokens: &mut Vec<XmlToken>) {
    if text.trim().is_empty() {
        text.clear();
    } else {
        tokens.push(XmlToken::Text(std::mem::take(text)));
    }
}

fn xml_tokens(data: &[u8]) -> Option<Vec<XmlToken>> {
    let mut reader = Reader::from_str(str::from_utf8(data).ok()?);
    reader.config_mut().expand_empty_elements = true;
    let mut tokens = Vec::new();
    let mut text = String::new();
    let mut depth = 0;
    loop {
        match reader.read_event().ok()? {
            Event::Start(tag) => {
                if depth == 0 && (!tokens.is_empty() || !text.trim().is_empty()) {
                    return None;
                }
                flush_text(&mut text, &mut tokens);
                tokens.push(opening_tag(&tag)?);
                depth += 1;
            }
            Event::End(_) if depth > 0 => {
                flush_text(&mut text, &mut tokens);
                tokens.push(XmlToken::End);
                depth -= 1;
            }
            Event::Text(value) => text.push_str(&value.xml10_content()),
            Event::CData(value) if depth > 0 => {
                text.push_str(&value.xml10_content());
            }
            Event::GeneralRef(value) if depth > 0 => {
                if let Some(character) = value.resolve_char_ref().ok()? {
                    text.push(character);
                } else {
                    text.push_str(quick_xml::escape::resolve_xml_entity(&value)?);
                }
            }
            Event::Decl(_) if tokens.is_empty() => {}
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof if depth == 0 && !tokens.is_empty() && text.trim().is_empty() => {
                return Some(tokens);
            }
            _ => return None,
        }
    }
}

/// Compare XML elements, attribute values and text, ignoring formatting and attribute order.
pub fn xml_equal(a: &[u8], b: &[u8]) -> bool {
    match (xml_tokens(a), xml_tokens(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}
