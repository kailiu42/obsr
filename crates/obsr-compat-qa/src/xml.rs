//! OBS XML normalization, structural comparison, and selector-based captures.

mod diff;
mod selector;
mod tree;

#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

pub(crate) use self::diff::Difference;
use self::selector::{Selector, Target};
use self::tree::{Content, Tree, is_checksum};
use crate::rewrite::Rewrites;

const MASKED: &str = "{{masked}}";
static NEXT_DOCUMENT: AtomicU64 = AtomicU64::new(0);

/// Normalization exceptions scoped to one XML response.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Options {
    pub(crate) mask: Vec<Mask>,
    pub(crate) unordered: Vec<String>,
}

/// A value to mask, required unless explicitly marked optional.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum Mask {
    Required(String),
    Detailed {
        selector: String,
        #[serde(default)]
        optional: bool,
    },
}

impl Mask {
    pub(crate) fn selector(&self) -> &str {
        match self {
            Self::Required(selector) | Self::Detailed { selector, .. } => selector,
        }
    }

    pub(crate) fn optional(&self) -> bool {
        matches!(self, Self::Detailed { optional: true, .. })
    }
}

impl Options {
    pub(crate) fn validate(&self) -> Result<()> {
        self.selectors().map(|_| ())
    }

    fn selectors(&self) -> Result<(Vec<Selector<'_>>, Vec<Selector<'_>>)> {
        let masks = self
            .mask
            .iter()
            .map(|mask| {
                let selector = Selector::parse(mask.selector())?;
                ensure!(
                    !is_checksum(selector.target()),
                    "mask {:?} targets a strict checksum",
                    mask.selector()
                );
                Ok(selector)
            })
            .collect::<Result<_>>()?;
        let unordered = self
            .unordered
            .iter()
            .map(|value| {
                let selector = Selector::parse(value)?;
                ensure!(
                    selector.attribute().is_none(),
                    "unordered selector {value:?} must select elements"
                );
                Ok(selector)
            })
            .collect::<Result<_>>()?;
        Ok((masks, unordered))
    }
}

/// An owned normalized response with selector hit counts in declaration order.
#[derive(Debug)]
pub(crate) struct Normalized {
    pub(crate) canonical: String,
    pub(crate) hits: Vec<usize>,
    tree: Tree,
    document: u64,
}

/// Validates the supported selector syntax independently of an XML document.
pub(crate) fn validate_selector(selector: &str) -> Result<()> {
    Selector::parse(selector).map(|_| ())
}

/// Writes a literal value for a double-quoted XML attribute.
pub(crate) fn escape_attribute(output: &mut String, value: &str) {
    tree::escape(output, value, tree::Escape::Attribute);
}

/// Matches either the absence of a selection or the value of a single match.
#[derive(Debug)]
pub(crate) struct Condition<'a> {
    selector: Selector<'a>,
    equals: Option<&'a str>,
}

impl<'a> Condition<'a> {
    pub(crate) fn new(selector: &'a str, equals: Option<&'a str>) -> Result<Self> {
        Ok(Self {
            selector: Selector::parse(selector)?,
            equals,
        })
    }

    fn matches(&self, tree: &Tree) -> bool {
        let targets = tree.select(&self.selector);
        match (self.equals, targets.as_slice()) {
            (None, []) => true,
            (Some(expected), [Target::Element(id)]) => tree.string_value(*id) == expected,
            (Some(expected), [Target::Attribute(id, index)]) => {
                tree.elements[*id].attributes[*index].value == expected
            }
            _ => false,
        }
    }
}

/// Evaluates every predicate against a single unnormalized XML document.
pub(crate) fn conditions_met(input: &[u8], conditions: &[Condition<'_>]) -> Result<bool> {
    let tree = Tree::parse(input, tree::Whitespace::Preserve)?;
    Ok(conditions.iter().all(|condition| condition.matches(&tree)))
}

/// Returns the decoded, unnormalized value of exactly one selected XML target.
pub(crate) fn capture(input: &[u8], selector: &str) -> Result<String> {
    let selector = Selector::parse(selector)?;
    let tree = Tree::parse(input, tree::Whitespace::Preserve)?;
    let mut matches = tree.select(&selector).into_iter();
    let target = matches.next().context("XML capture matched no values")?;
    ensure!(
        matches.next().is_none(),
        "XML capture matched multiple values"
    );
    Ok(match target {
        Target::Element(id) => tree.string_value(id),
        Target::Attribute(id, index) => tree.elements[id].attributes[index].value.clone(),
    })
}

/// Applies the scenario rules before serializing the XML in canonical form.
pub(crate) fn normalize(
    input: &[u8],
    options: &Options,
    rewrites: &Rewrites,
) -> Result<Normalized> {
    let (masks, unordered) = options.selectors()?;
    let mut tree = Tree::parse(input, tree::Whitespace::StripFormatting)?;
    let rewrites = rewrites.compile();
    if !rewrites.is_empty() {
        for element in &mut tree.elements {
            if element.protected {
                continue;
            }
            for attribute in &mut element.attributes {
                if !is_checksum(&attribute.name) {
                    attribute.origin = rewrites.apply(&mut attribute.value);
                }
            }
            for child in &mut element.children {
                if let Content::Text(text, origin) = child {
                    *origin = rewrites.apply(text);
                }
            }
        }
    }

    // Resolve all selectors before changing values: one mask cannot change another
    // selector's predicate or make a later selector observe a synthetic placeholder.
    let masks: Vec<_> = masks.iter().map(|mask| tree.select(mask)).collect();
    let mut parents = Vec::new();
    for selector in &unordered {
        parents.extend(tree.select(selector).into_iter().map(Target::element));
    }
    let precedence = options.mask.iter().zip(&masks);
    for (mask, targets) in precedence
        .clone()
        .filter(|(mask, _)| mask.optional())
        .chain(precedence.filter(|(mask, _)| !mask.optional()))
    {
        for &target in targets {
            let element = &mut tree.elements[target.element()];
            ensure!(
                !element.protected
                    && match target {
                        Target::Element(_) => true,
                        Target::Attribute(_, index) =>
                            !is_checksum(&element.attributes[index].name),
                    },
                "mask {:?} targets a strict checksum",
                mask.selector()
            );
            match target {
                Target::Element(_) => {
                    element.optional = mask.optional();
                    let mut has_text = false;
                    for child in &mut element.children {
                        if let Content::Text(text, origin) = child {
                            *origin = None;
                            text.clear();
                            text.push_str(MASKED);
                            has_text = true;
                        }
                    }
                    if !has_text && element.children.is_empty() {
                        element
                            .children
                            .push(Content::Text(MASKED.to_owned(), None));
                    }
                }
                Target::Attribute(_, index) => {
                    let attribute = &mut element.attributes[index];
                    attribute.optional = mask.optional();
                    attribute.origin = None;
                    attribute.value.clear();
                    attribute.value.push_str(MASKED);
                }
            }
        }
    }

    // IDs are allocated in preorder, so children must be sorted before their parents.
    parents.sort_unstable();
    parents.dedup();
    for id in parents.into_iter().rev() {
        tree.sort_children(id)?;
    }
    if !masks.is_empty() || !rewrites.is_empty() {
        tree.reindex();
    }

    Ok(Normalized {
        canonical: tree.canonical(0),
        hits: masks.iter().map(Vec::len).collect(),
        tree,
        document: NEXT_DOCUMENT.fetch_add(1, Ordering::Relaxed),
    })
}
