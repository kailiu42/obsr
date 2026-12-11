use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicUsize, Ordering};

use obsr_model::xml;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion, escape};
use serde::Serialize;
use serde::de::DeserializeOwned;

// This module is compiled once per integration test; not all use both formats.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub enum Schema {
    Rng(&'static str),
    Xsd(&'static str),
}

pub fn assert_contract<T: Serialize + DeserializeOwned>(input: &str, schema: Option<Schema>) {
    let loose = xml::from_str::<T>(input).expect("OBS response must decode");
    let strict = xml::from_str_strict::<T>(input).expect("no golden content may be lost");
    let expected = canonical(input);
    let encoded = xml::to_string(&loose).expect("OBS DTO must encode");
    pretty_assertions::assert_eq!(canonical(&encoded), expected);
    assert_eq!(
        xml::to_string(&strict).expect("strict DTO must encode"),
        encoded
    );
    if let Some(schema) = schema {
        validate(input, schema);
        validate(&encoded, schema);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Start(String, Vec<(String, String)>),
    End,
    Text(String),
}

fn canonical(input: &str) -> Vec<Token> {
    fn start(tag: &BytesStart<'_>) -> Token {
        let mut attributes: Vec<_> = tag
            .attributes()
            .map(|attr| {
                let attr = attr.expect("valid fixture attribute");
                let value = attr
                    .normalized_value(XmlVersion::Implicit1_0)
                    .expect("valid attribute value");
                (attr.key.into_inner().to_owned(), value.into_owned())
            })
            .collect();
        attributes.sort_unstable();
        Token::Start(tag.name().into_inner().to_owned(), attributes)
    }

    let mut reader = Reader::from_str(input);
    let mut tokens = Vec::new();
    let mut text = String::new();
    loop {
        let event = reader.read_event().expect("well-formed fixture XML");
        match event {
            Event::Text(value) => text.push_str(&value.xml10_content()),
            Event::CData(value) => text.push_str(&value.xml10_content()),
            Event::GeneralRef(reference) => {
                if let Some(ch) = reference
                    .resolve_char_ref()
                    .expect("valid character reference")
                {
                    text.push(ch);
                } else {
                    text.push_str(escape::resolve_xml_entity(&reference).expect("known entity"));
                }
            }
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
            Event::DocType(_) => panic!("golden fixtures must not use DTDs"),
            Event::Start(_) | Event::Empty(_) | Event::End(_) | Event::Eof => {
                if text.trim_matches([' ', '\t', '\r', '\n']).is_empty() {
                    text.clear();
                } else {
                    tokens.push(Token::Text(std::mem::take(&mut text)));
                }
                match event {
                    Event::Start(tag) => tokens.push(start(&tag)),
                    Event::Empty(tag) => {
                        tokens.push(start(&tag));
                        tokens.push(Token::End);
                    }
                    Event::End(_) => tokens.push(Token::End),
                    Event::Eof => return tokens,
                    _ => unreachable!("only tags and EOF delimit text"),
                }
            }
        }
    }
}

pub fn validate(input: &str, schema: Schema) {
    let (option, name) = match schema {
        Schema::Rng(name) => ("--relaxng", name),
        Schema::Xsd(name) => ("--schema", name),
    };
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/upstream/schema")
        .join(name);
    let fixture = TempXml::new(input);
    let output = Command::new("xmllint")
        .args(["--nonet", "--noout", option])
        .arg(path)
        .arg(&fixture.0)
        .output()
        .expect("install xmllint (libxml2-utils or libxml2-tools) for OBS XML contract tests");
    assert!(
        output.status.success(),
        "{name} rejected XML:\n{}\n{input}",
        String::from_utf8_lossy(&output.stderr),
    );
}

struct TempXml(PathBuf);

impl TempXml {
    fn new(input: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "obsr-contract-{}-{}.xml",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(tmp).expect("create integration-test temp directory");
        let path = tmp.join(name);
        let mut file = fs::File::create_new(&path).expect("reserve a unique XML fixture path");
        let temp = Self(path);
        file.write_all(input.as_bytes())
            .expect("write XML to validate");
        temp
    }
}

impl Drop for TempXml {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
