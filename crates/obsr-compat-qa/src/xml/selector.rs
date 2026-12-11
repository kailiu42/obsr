use anyhow::{Context, Result, bail, ensure};

use super::tree::Tree;

#[derive(Clone, Copy, Debug)]
pub(super) enum Target {
    Element(usize),
    Attribute(usize, usize),
}

impl Target {
    pub(super) fn element(self) -> usize {
        match self {
            Self::Element(id) | Self::Attribute(id, _) => id,
        }
    }
}

#[derive(Debug)]
pub(super) struct Selector<'a> {
    steps: Vec<Step<'a>>,
    descendant: bool,
    attribute: Option<&'a str>,
}

#[derive(Debug)]
struct Step<'a> {
    name: &'a str,
    predicate: Option<Predicate<'a>>,
}

#[derive(Debug)]
enum Predicate<'a> {
    Attribute { name: &'a str, value: &'a str },
    Position(usize),
}

impl<'a> Selector<'a> {
    pub(super) fn parse(value: &'a str) -> Result<Self> {
        Self::parse_inner(value).with_context(|| format!("invalid XML selector {value:?}"))
    }

    fn parse_inner(value: &'a str) -> Result<Self> {
        let mut remaining = value.strip_prefix('/').context("path must start with /")?;
        let descendant = remaining.starts_with('/');
        if descendant {
            remaining = &remaining[1..];
        }
        let mut steps = Vec::new();
        loop {
            if let Some(attribute) = remaining.strip_prefix('@') {
                ensure!(!steps.is_empty(), "attribute requires an owning element");
                ensure!(valid_name(attribute), "invalid terminal attribute");
                return Ok(Self {
                    steps,
                    descendant,
                    attribute: Some(attribute),
                });
            }
            let end = remaining.find(['/', '[']).unwrap_or(remaining.len());
            let (name, rest) = remaining.split_at(end);
            ensure!(valid_name(name), "invalid element name");
            let (predicate, rest) = if let Some(rest) = rest.strip_prefix('[') {
                let (predicate, rest) = Predicate::parse(rest)?;
                (Some(predicate), rest)
            } else {
                (None, rest)
            };
            steps.push(Step { name, predicate });
            if rest.is_empty() {
                return Ok(Self {
                    steps,
                    descendant,
                    attribute: None,
                });
            }
            remaining = rest.strip_prefix('/').context("expected / after element")?;
        }
    }

    pub(super) fn attribute(&self) -> Option<&str> {
        self.attribute
    }

    pub(super) fn target(&self) -> &str {
        self.attribute
            .or_else(|| self.steps.last().map(|step| step.name))
            .unwrap_or_default()
    }

    pub(super) fn matches(&self, tree: &Tree, mut node: usize, attribute: Option<&str>) -> bool {
        if !match (self.attribute, attribute) {
            (Some(pattern), Some(name)) => name_matches(pattern, name),
            (None, None) => true,
            _ => false,
        } {
            return false;
        }
        for (index, step) in self.steps.iter().enumerate().rev() {
            let element = &tree.elements[node];
            if !name_matches(step.name, &element.name)
                || step
                    .predicate
                    .as_ref()
                    .is_some_and(|predicate| match predicate {
                        Predicate::Attribute { name, value } => element
                            .attributes
                            .iter()
                            .all(|attribute| attribute.name != *name || attribute.value != *value),
                        Predicate::Position(position) => {
                            let actual = if step.name == "*" {
                                element.index.position
                            } else {
                                element.index.ordinal
                            };
                            actual != *position
                        }
                    })
            {
                return false;
            }
            if index == 0 {
                return self.descendant || element.parent.is_none();
            }
            let Some(parent) = element.parent else {
                return false;
            };
            node = parent;
        }
        false
    }
}

impl<'a> Predicate<'a> {
    fn parse(value: &'a str) -> Result<(Self, &'a str)> {
        let value = value.trim_start();
        if let Some(value) = value.strip_prefix('@') {
            let (name, quoted) = value
                .split_once('=')
                .context("expected attribute equality")?;
            let name = name.trim_end();
            ensure!(
                name != "*" && valid_name(name),
                "invalid predicate attribute"
            );
            let quoted = quoted.trim_start();
            let Some(quote @ ('\'' | '"')) = quoted.chars().next() else {
                bail!("predicate value must be quoted");
            };
            let (value, rest) = quoted[1..]
                .split_once(quote)
                .context("unclosed quoted value")?;
            let rest = rest
                .trim_start()
                .strip_prefix(']')
                .context("unclosed predicate")?;
            Ok((Self::Attribute { name, value }, rest))
        } else {
            let (index, rest) = value.split_once(']').context("unclosed predicate")?;
            let index = index.trim_end();
            ensure!(
                !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit()),
                "expected attribute equality or a positive position"
            );
            let index = index.parse()?;
            ensure!(index > 0, "positions start at 1");
            Ok((Self::Position(index), rest))
        }
    }
}

pub(super) fn name_matches(pattern: &str, name: &str) -> bool {
    pattern == "*" || pattern == name
}

fn valid_name(name: &str) -> bool {
    if name == "*" {
        return true;
    }
    let mut parts = name.split(':');
    let valid = |part: &str| {
        let mut chars = part.chars();
        chars.next().is_some_and(name_start)
            && chars.all(|ch| {
                name_start(ch)
                    || matches!(ch, '-' | '.' | '0'..='9' | '\u{b7}' | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
            })
    };
    parts.next().is_some_and(valid) && parts.next().is_none_or(valid) && parts.next().is_none()
}

fn name_start(ch: char) -> bool {
    matches!(
        ch,
        'a'..='z' | 'A'..='Z' | '_' | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}'
            | '\u{f8}'..='\u{2ff}' | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}'
            | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}'
            | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}'
            | '\u{10000}'..='\u{effff}'
    )
}
