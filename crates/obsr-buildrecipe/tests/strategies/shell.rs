//! Words, variable references, and conditional blocks for shell recipes.

use std::fmt::Write as _;

use proptest::prelude::*;

use super::preprocess::{Item, block};
use super::token;

const WORD_BYTES: &[u8] = b"abc014._+- \t%$'\"";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quoting {
    Bare,
    Single,
    Double,
}

impl Quoting {
    fn for_byte(self, byte: u8) -> Self {
        match self {
            Self::Bare | Self::Single if byte == b'\'' => Self::Double,
            Self::Bare if matches!(byte, b' ' | b'\t' | b'"' | b'$') => Self::Single,
            Self::Double if matches!(byte, b'"' | b'$') => Self::Single,
            _ => self,
        }
    }

    fn delimiter(self) -> Option<char> {
        match self {
            Self::Bare => None,
            Self::Single => Some('\''),
            Self::Double => Some('"'),
        }
    }
}

/// A nonempty literal word and its preferred quoting style.
#[derive(Debug)]
pub struct Word {
    pub value: String,
    quoting: Quoting,
}

impl Word {
    pub fn render_into(&self, text: &mut String) {
        let mut active = Quoting::Bare;
        for byte in self.value.bytes() {
            let next = self.quoting.for_byte(byte);
            if active != next {
                if let Some(close) = active.delimiter() {
                    text.push(close);
                }
                if let Some(open) = next.delimiter() {
                    text.push(open);
                }
                active = next;
            }
            text.push(char::from(byte));
        }
        if let Some(close) = active.delimiter() {
            text.push(close);
        }
    }
}

pub fn word() -> impl Strategy<Value = Word> {
    (
        prop::collection::vec(prop::sample::select(WORD_BYTES), 1..=10),
        prop_oneof![
            Just(Quoting::Bare),
            Just(Quoting::Single),
            Just(Quoting::Double),
        ],
    )
        .prop_map(|(bytes, quoting)| Word {
            value: bytes.into_iter().map(char::from).collect(),
            quoting,
        })
}

/// Spelling of a simple shell variable reference.
#[derive(Clone, Copy, Debug)]
pub enum Reference {
    Plain,
    Braced,
}

/// A reference to a scalar whose value is a shell-safe token.
#[derive(Debug)]
pub struct Variable {
    pub value: String,
    reference: Reference,
    quoted: bool,
}

impl Variable {
    pub fn render_into(&self, text: &mut String, name: &str) {
        if self.quoted {
            text.push('"');
        }
        text.push('$');
        if matches!(self.reference, Reference::Braced) {
            text.push('{');
            text.push_str(name);
            text.push('}');
        } else {
            text.push_str(name);
        }
        if self.quoted {
            text.push('"');
        }
    }
}

pub fn variable(reference: Reference) -> impl Strategy<Value = Variable> {
    (token(), any::<bool>()).prop_map(move |(value, quoted)| Variable {
        value,
        reference,
        quoted,
    })
}

/// A top-level if/elif chain with optional else and recursively generated bodies.
pub fn conditional() -> impl Strategy<Value = Item> {
    (
        prop::collection::vec((any::<bool>(), block()), 2..=3),
        prop::option::of(block()),
    )
        .prop_map(|(mut branches, mut otherwise)| {
            for (_, body) in &mut branches {
                body.push(Item::Line);
            }
            if let Some(body) = &mut otherwise {
                body.push(Item::Line);
            }
            Item::If {
                branches,
                otherwise,
            }
        })
}

#[derive(Clone, Copy, Debug)]
pub enum Format {
    Pkgbuild,
    Apkbuild,
}

pub const ORPHAN_ELIF: &[u8] = b"pkgname=sample\nelif test -n yes; then\n";

/// Renders marker assignments and returns the dependencies visible in the model.
pub fn render_conditional(item: &Item, format: Format) -> (String, Vec<String>) {
    struct Model {
        text: String,
        kept: Vec<String>,
        next: usize,
    }

    impl Model {
        fn walk(&mut self, item: &Item, visible: bool) {
            match item {
                Item::Line => {
                    let next = self.next;
                    let marker = format!("branch{next}");
                    writeln!(self.text, "_branch{next}={marker}")
                        .expect("writing to a String cannot fail");
                    self.next += 1;
                    if visible {
                        self.kept.push(marker);
                    }
                }
                Item::If {
                    branches,
                    otherwise,
                } => {
                    let selected = branches.iter().position(|(value, _)| *value);
                    for (i, (condition, body)) in branches.iter().enumerate() {
                        let keyword = if i == 0 { "if" } else { "elif" };
                        let flag = if *condition { "-n" } else { "-z" };
                        writeln!(self.text, "{keyword} test {flag} yes; then")
                            .expect("writing to a String cannot fail");
                        for item in body {
                            self.walk(item, visible && selected == Some(i));
                        }
                    }
                    if let Some(body) = otherwise {
                        self.text.push_str("else\n");
                        for item in body {
                            self.walk(item, visible && selected.is_none());
                        }
                    }
                    self.text.push_str("fi\n");
                }
            }
        }
    }

    let mut model = Model {
        text: String::new(),
        kept: vec!["base".to_owned()],
        next: 0,
    };
    model.walk(item, true);
    model.walk(&Item::Line, true);

    // An initial word keeps an unset first marker from creating a leading
    // empty field in PKGBUILD's unquoted expansion.
    let (start, end) = match format {
        Format::Pkgbuild => ("depends=(base", ")\n"),
        Format::Apkbuild => ("depends=\"base", "\"\n"),
    };
    model.text.push_str(start);
    for index in 0..model.next {
        write!(model.text, " $_branch{index}").expect("writing to a String cannot fail");
    }
    model.text.push_str(end);
    (model.text, model.kept)
}
