use std::{collections::HashMap, sync::Arc};

use bstr::BString;

use crate::perl::is_space;

#[derive(Debug, Clone)]
pub(super) struct Definition {
    pub(super) body: Arc<BString>,
    pub(super) options: Option<Arc<BString>>,
}

/// An isolated set of named RPM macro definitions.
#[derive(Debug, Clone)]
pub struct MacroTable {
    pub(super) definitions: HashMap<BString, Definition>,
}

impl Default for MacroTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MacroTable {
    /// Creates a table with the standard empty `%nil` macro.
    pub fn new() -> Self {
        let mut table = Self {
            definitions: HashMap::new(),
        };
        table.insert(b"nil", None, BString::default());
        table
    }

    /// Initializes definitions in order from already-normalized `%define` lines.
    pub fn from_definitions(definitions: &[BString]) -> Self {
        let mut table = Self::new();
        table.add_definitions(definitions);
        table
    }

    /// Lists names of non-parametric definitions in unspecified order.
    pub fn plain_names(&self) -> impl Iterator<Item = &[u8]> {
        self.definitions
            .iter()
            .filter(|(_, definition)| definition.options.is_none())
            .map(|(name, _)| name.as_slice())
    }

    pub(super) fn insert(&mut self, name: &[u8], options: Option<&[u8]>, body: BString) {
        self.definitions.insert(
            BString::from(name),
            Definition {
                options: options.map(|bytes| Arc::new(BString::from(bytes))),
                body: Arc::new(body),
            },
        );
    }

    pub(super) fn add_definitions(&mut self, definitions: &[BString]) {
        for line in definitions {
            if let Some(definition) = line.strip_prefix(b"%define")
                && let Some((name, options, body)) = read_definition(definition)
            {
                self.insert(name, options, BString::from(body));
            }
        }
    }

    pub(crate) fn body(&self, name: &[u8]) -> Option<&[u8]> {
        self.definitions
            .get(name)
            .map(|entry| entry.body.as_slice())
    }

    pub(crate) fn set_body(&mut self, name: &[u8], body: BString) {
        if let Some(entry) = self.definitions.get_mut(name) {
            entry.body = Arc::new(body);
        } else {
            self.insert(name, None, body);
        }
    }
}

pub(super) type ParsedDefinition<'input> = (&'input [u8], Option<&'input [u8]>, &'input [u8]);

pub(super) fn read_definition(input: &[u8]) -> Option<ParsedDefinition<'_>> {
    let input = trim_start(input);
    let end = input
        .iter()
        .position(|&b| !name_byte(b))
        .unwrap_or(input.len());
    if end == 0 {
        return None;
    }
    let (name, mut body) = input.split_at(end);
    let options = body.strip_prefix(b"(").and_then(|tail| {
        let close = tail.iter().position(|&b| b == b')')?;
        body = &tail[close + 1..];
        Some(&tail[..close])
    });
    Some((name, options, trim_start(body)))
}

pub(super) fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub(super) fn trim_start(input: &[u8]) -> &[u8] {
    let start = input
        .iter()
        .position(|&b| !is_space(b))
        .unwrap_or(input.len());
    &input[start..]
}

pub(crate) fn add_raw_macros(macros: &mut Vec<BString>, raw: &[u8]) {
    // Perl split drops trailing empty fields, but preserves blank lines within a block.
    let Some(end) = raw.iter().rposition(|&b| b != b'\n') else {
        return;
    };
    for line in raw[..=end].split(|&b| b == b'\n') {
        if let Some(prev) = macros.last_mut().filter(|prev| prev.ends_with(b"\\")) {
            prev.pop();
            prev.push(b'\n');
            prev.extend_from_slice(line);
        } else if let Some(body) = line.strip_prefix(b"%") {
            let mut definition = Vec::with_capacity(b"%define ".len() + body.len());
            definition.extend_from_slice(b"%define ");
            definition.extend_from_slice(body);
            macros.push(definition.into());
        } else {
            macros.push(BString::from(line));
        }
    }
}
