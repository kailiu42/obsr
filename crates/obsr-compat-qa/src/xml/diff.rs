use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};

use anyhow::Result;
use serde::Serialize;

use super::Normalized;
use super::selector::{Selector, Target};
use super::tree::{Content, Tree, is_checksum};
use crate::rewrite::equivalent;

const PREVIEW_CHARS: usize = 120;

/// A structured XML difference; strict checksum differences cannot be waived.
#[derive(Debug, Serialize)]
pub(crate) struct Difference {
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) checksum: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) after: Option<String>,
    #[serde(skip)]
    left: Option<Location>,
    #[serde(skip)]
    right: Option<Location>,
}

#[derive(Clone, Copy, Debug)]
struct Location {
    document: u64,
    target: Target,
}

impl Normalized {
    /// Compares XML structure, preserving known-selector locations on both sides.
    pub(crate) fn diff(&self, other: &Self) -> Vec<Difference> {
        self.diff_with_checksum_order(other, true)
    }

    /// In an archive manifest, a reorder changes member order, not member contents.
    pub(crate) fn diff_manifest(&self, other: &Self) -> Vec<Difference> {
        self.diff_with_checksum_order(other, false)
    }

    fn diff_with_checksum_order(&self, other: &Self, strict_order: bool) -> Vec<Difference> {
        if self.canonical == other.canonical {
            return Vec::new();
        }
        let mut comparison = Comparison {
            left: self,
            right: other,
            left_signatures: signatures(&self.tree),
            right_signatures: signatures(&other.tree),
            strict_order,
            differences: Vec::new(),
        };
        if self.tree.elements[0].expanded() == other.tree.elements[0].expanded() {
            comparison.elements(0, 0);
        } else {
            comparison.unmatched(Side::Left, 0);
            comparison.unmatched(Side::Right, 0);
        }
        comparison.differences
    }

    /// Tests a known-difference selector at the actual differing target in this document.
    pub(crate) fn matches(&self, selector: &str, difference: &Difference) -> Result<bool> {
        let selector = Selector::parse(selector)?;
        if difference.checksum {
            return Ok(false);
        }
        Ok([difference.left, difference.right]
            .into_iter()
            .flatten()
            .filter(|location| location.document == self.document)
            .any(|location| match location.target {
                Target::Element(node) => selector.matches(&self.tree, node, None),
                Target::Attribute(node, index) => selector.matches(
                    &self.tree,
                    node,
                    Some(&self.tree.elements[node].attributes[index].name),
                ),
            }))
    }
}

#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
}

struct Comparison<'a> {
    left: &'a Normalized,
    right: &'a Normalized,
    left_signatures: Vec<Signature>,
    right_signatures: Vec<Signature>,
    strict_order: bool,
    differences: Vec<Difference>,
}

impl Comparison<'_> {
    fn elements(&mut self, left: usize, right: usize) {
        self.namespaces(left, right);
        self.attributes(left, right);
        let a = &self.left.tree.elements[left];
        let b = &self.right.tree.elements[right];
        let mut groups = HashMap::<_, SiblingGroup>::new();
        let mut left_text = Vec::new();
        let mut right_text = Vec::new();
        for (position, child) in a.children.iter().enumerate() {
            match child {
                Content::Element(id) => groups
                    .entry(self.left.tree.elements[*id].key())
                    .or_default()
                    .left
                    .push(position),
                Content::Text(..) => left_text.push(position),
            }
        }
        for (position, child) in b.children.iter().enumerate() {
            match child {
                Content::Element(id) => groups
                    .entry(self.right.tree.elements[*id].key())
                    .or_default()
                    .right
                    .push(position),
                Content::Text(..) => right_text.push(position),
            }
        }
        let mut pairs = Pairs::new(a.children.len(), b.children.len());
        for (&left, &right) in left_text.iter().zip(&right_text) {
            pairs.link(left, right);
        }
        for group in groups.into_values() {
            if group.left.len().max(group.right.len()) > 1
                && !group.left.is_empty()
                && !group.right.is_empty()
            {
                // Anchor equal subtrees before matching changed duplicate siblings by
                // position. Otherwise moving unnamed siblings looks like changing values.
                let mut candidates = HashMap::<u64, VecDeque<usize>>::new();
                for &position in &group.right {
                    if let Content::Element(id) = b.children[position] {
                        candidates
                            .entry(self.right_signatures[id].hash)
                            .or_default()
                            .push_back(position);
                    }
                }
                for &position in &group.left {
                    if let Content::Element(id) = a.children[position]
                        && let Some(candidate) = candidates
                            .get_mut(&self.left_signatures[id].hash)
                            .and_then(VecDeque::pop_front)
                    {
                        pairs.link(position, candidate);
                    }
                }
            }
            let mut unmatched_right = group.right.into_iter().filter(|&right| !pairs.right[right]);
            for left in group.left {
                if pairs.left[left].is_none()
                    && let Some(right) = unmatched_right.next()
                {
                    pairs.left[left] = Some(right);
                }
            }
        }
        for right in pairs.left.iter().copied().flatten() {
            pairs.right[right] = true;
        }

        let a_target = Target::Element(left);
        let b_target = Target::Element(right);
        let protected = a.protected || b.protected;
        let text_count = left_text.len().max(right_text.len());
        let mut reordered = false;
        let mut reorder_checksum = protected;
        let mut max_position = 0;
        let mut strict_max = 0;
        let mut text_index = 0;
        for (child, position) in a.children.iter().zip(pairs.left) {
            if let Some(position) = position {
                let strict = match child {
                    Content::Element(id) => self.left_signatures[*id].checksum,
                    Content::Text(..) => protected,
                } || match b.children[position] {
                    Content::Element(id) => self.right_signatures[id].checksum,
                    Content::Text(..) => protected,
                };
                if position < max_position {
                    reordered = true;
                    reorder_checksum |= strict || position < strict_max;
                }
                max_position = max_position.max(position);
                if strict {
                    strict_max = strict_max.max(position);
                }
                match (child, &b.children[position]) {
                    (Content::Element(a), Content::Element(b)) => self.elements(*a, *b),
                    (Content::Text(a, l), Content::Text(b, r)) => {
                        text_index += 1;
                        if !equivalent((a, l.as_deref()), (b, r.as_deref())) {
                            self.record(
                                "text-changed",
                                protected,
                                Some((a_target, Some(a))),
                                Some((b_target, Some(b))),
                                Detail::text(text_index, text_count),
                            );
                        }
                    }
                    _ => unreachable!("only matching child kinds are paired"),
                }
            } else {
                match child {
                    Content::Element(node) => self.unmatched(Side::Left, *node),
                    Content::Text(text, _) => {
                        text_index += 1;
                        self.record(
                            "missing-text",
                            protected,
                            Some((a_target, Some(text))),
                            None,
                            Detail::text(text_index, text_count),
                        );
                    }
                }
            }
        }
        let mut text_index = 0;
        for (child, is_matched) in b.children.iter().zip(pairs.right) {
            if matches!(child, Content::Text(..)) {
                text_index += 1;
            }
            if !is_matched {
                match child {
                    Content::Element(node) => self.unmatched(Side::Right, *node),
                    Content::Text(text, _) => self.record(
                        "extra-text",
                        protected,
                        None,
                        Some((b_target, Some(text))),
                        Detail::text(text_index, text_count),
                    ),
                }
            }
        }
        if reordered && !(a.unordered && b.unordered) {
            self.record(
                "order",
                self.strict_order && reorder_checksum,
                Some((a_target, None)),
                Some((b_target, None)),
                Detail::None,
            );
        }
    }

    fn attributes(&mut self, left: usize, right: usize) {
        let a = &self.left.tree.elements[left];
        let b = &self.right.tree.elements[right];
        for (i, j) in merge_indices(a.attributes.len(), b.attributes.len(), |i, j| {
            a.attributes[i].expanded().cmp(&b.attributes[j].expanded())
        }) {
            let before = i.map(|i| &a.attributes[i]);
            let after = j.map(|j| &b.attributes[j]);
            let checksum = a.protected
                || b.protected
                || before.is_some_and(|attribute| is_checksum(&attribute.name))
                || after.is_some_and(|attribute| is_checksum(&attribute.name));
            if let (Some(i), Some(j)) = (i, j)
                && a.attributes[i].name != b.attributes[j].name
            {
                self.record(
                    "attribute-name",
                    checksum,
                    Some((Target::Attribute(left, i), Some(&a.attributes[i].name))),
                    Some((Target::Attribute(right, j), Some(&b.attributes[j].name))),
                    Detail::None,
                );
            }
            let kind = match (before, after) {
                (Some(a), Some(b))
                    if !equivalent(
                        (&a.value, a.origin.as_deref()),
                        (&b.value, b.origin.as_deref()),
                    ) =>
                {
                    "attribute-changed"
                }
                (Some(a), None) if checksum || !a.optional => "missing-attribute",
                (None, Some(b)) if checksum || !b.optional => "extra-attribute",
                _ => continue,
            };
            self.record(
                kind,
                checksum,
                i.map(|i| {
                    (
                        Target::Attribute(left, i),
                        Some(a.attributes[i].value.as_str()),
                    )
                }),
                j.map(|j| {
                    (
                        Target::Attribute(right, j),
                        Some(b.attributes[j].value.as_str()),
                    )
                }),
                Detail::None,
            );
        }
    }

    fn namespaces(&mut self, left: usize, right: usize) {
        let a = &self.left.tree.elements[left];
        let b = &self.right.tree.elements[right];
        for (i, j) in merge_indices(a.bindings.len(), b.bindings.len(), |i, j| {
            a.bindings[i].0.cmp(&b.bindings[j].0)
        }) {
            let before = i.map(|i| &a.bindings[i]);
            let after = j.map(|j| &b.bindings[j]);
            if before == after {
                continue;
            }
            let prefix = before.or(after).map_or("", |(prefix, _)| prefix);
            self.record(
                "namespace",
                a.protected || b.protected,
                before.map(|(_, uri)| (Target::Element(left), Some(uri.as_str()))),
                after.map(|(_, uri)| (Target::Element(right), Some(uri.as_str()))),
                Detail::Namespace(prefix),
            );
        }
    }

    fn unmatched(&mut self, side: Side, node: usize) {
        let (source, signature) = match side {
            Side::Left => (self.left, self.left_signatures[node]),
            Side::Right => (self.right, self.right_signatures[node]),
        };
        let element = &source.tree.elements[node];
        if !element.optional || element.protected || element.parent.is_none() {
            let value = if element.protected {
                first_text(&element.children)
            } else {
                None
            };
            self.one_sided(
                side,
                "missing-element",
                "extra-element",
                element.protected,
                Target::Element(node),
                value,
            );
        }
        if signature.checksum {
            self.checksums_in_subtree(side, source, node, true);
        }
    }

    fn checksums_in_subtree(&mut self, side: Side, source: &Normalized, node: usize, root: bool) {
        let element = &source.tree.elements[node];
        if !root && is_checksum(&element.name) {
            self.one_sided(
                side,
                "missing-element",
                "extra-element",
                true,
                Target::Element(node),
                first_text(&element.children),
            );
        }
        for (i, attribute) in element.attributes.iter().enumerate() {
            if is_checksum(&attribute.name) {
                self.one_sided(
                    side,
                    "missing-attribute",
                    "extra-attribute",
                    true,
                    Target::Attribute(node, i),
                    Some(&attribute.value),
                );
            }
        }
        for child in &element.children {
            if let Content::Element(node) = child {
                self.checksums_in_subtree(side, source, *node, false);
            }
        }
    }

    fn one_sided(
        &mut self,
        side: Side,
        missing: &str,
        extra: &str,
        checksum: bool,
        target: Target,
        value: Option<&str>,
    ) {
        match side {
            Side::Left => self.record(missing, checksum, Some((target, value)), None, Detail::None),
            Side::Right => self.record(extra, checksum, None, Some((target, value)), Detail::None),
        }
    }

    fn record(
        &mut self,
        kind: &str,
        checksum: bool,
        left: Option<(Target, Option<&str>)>,
        right: Option<(Target, Option<&str>)>,
        detail: Detail<'_>,
    ) {
        let (source, target) = match (left, right) {
            (Some((target, _)), _) => (self.left, target),
            (None, Some((target, _))) => (self.right, target),
            (None, None) => unreachable!("difference has at least one side"),
        };
        let mut path = source.tree.path(target.element());
        if let Target::Attribute(node, index) = target {
            let _ = write!(
                path,
                "/@{}",
                source.tree.elements[node].attributes[index].name
            );
        }
        match detail {
            Detail::None => {}
            Detail::Text(index) => {
                let _ = write!(path, "/text()[{index}]");
            }
            Detail::Namespace("") => path.push_str("/@xmlns"),
            Detail::Namespace(prefix) => {
                let _ = write!(path, "/@xmlns:{prefix}");
            }
        }
        self.differences.push(Difference {
            path,
            kind: kind.to_owned(),
            checksum,
            before: left.and_then(|(_, value)| value.map(preview)),
            after: right.and_then(|(_, value)| value.map(preview)),
            left: left.map(|(target, _)| Location {
                document: self.left.document,
                target,
            }),
            right: right.map(|(target, _)| Location {
                document: self.right.document,
                target,
            }),
        });
    }
}

enum Detail<'a> {
    None,
    Text(usize),
    Namespace(&'a str),
}

impl Detail<'_> {
    fn text(index: usize, count: usize) -> Self {
        if count == 1 {
            Self::None
        } else {
            Self::Text(index)
        }
    }
}

#[derive(Default)]
struct SiblingGroup {
    left: Vec<usize>,
    right: Vec<usize>,
}

struct Pairs {
    left: Vec<Option<usize>>,
    right: Vec<bool>,
}

impl Pairs {
    fn new(left: usize, right: usize) -> Self {
        Self {
            left: vec![None; left],
            right: vec![false; right],
        }
    }

    fn link(&mut self, left: usize, right: usize) {
        self.left[left] = Some(right);
        self.right[right] = true;
    }
}

#[derive(Clone, Copy, Default)]
struct Signature {
    hash: u64,
    checksum: bool,
}

fn signatures(tree: &Tree) -> Vec<Signature> {
    let mut signatures = vec![Signature::default(); tree.elements.len()];
    for (id, element) in tree.elements.iter().enumerate().rev() {
        let mut hasher = DefaultHasher::new();
        let mut checksum = element.protected;
        element.expanded().hash(&mut hasher);
        element.bindings.hash(&mut hasher);
        element.attributes.len().hash(&mut hasher);
        for attribute in &element.attributes {
            attribute.name.hash(&mut hasher);
            attribute.value.hash(&mut hasher);
            checksum |= is_checksum(&attribute.name);
        }
        for child in &element.children {
            match child {
                Content::Element(id) => {
                    0u8.hash(&mut hasher);
                    signatures[*id].hash.hash(&mut hasher);
                    checksum |= signatures[*id].checksum;
                }
                Content::Text(text, _) => {
                    1u8.hash(&mut hasher);
                    text.hash(&mut hasher);
                }
            }
        }
        signatures[id] = Signature {
            hash: hasher.finish(),
            checksum,
        };
    }
    signatures
}

fn merge_indices(
    left: usize,
    right: usize,
    compare: impl Fn(usize, usize) -> Ordering,
) -> impl Iterator<Item = (Option<usize>, Option<usize>)> {
    let (mut i, mut j) = (0, 0);
    std::iter::from_fn(move || {
        let (a, b) = match (i < left, j < right) {
            (true, true) => match compare(i, j) {
                Ordering::Equal => (Some(i), Some(j)),
                Ordering::Less => (Some(i), None),
                Ordering::Greater => (None, Some(j)),
            },
            (true, false) => (Some(i), None),
            (false, true) => (None, Some(j)),
            (false, false) => return None,
        };
        i += usize::from(a.is_some());
        j += usize::from(b.is_some());
        Some((a, b))
    })
}

fn preview(value: &str) -> String {
    if let Some((end, _)) = value.char_indices().nth(PREVIEW_CHARS) {
        let mut summary = String::with_capacity(end + '…'.len_utf8());
        summary.push_str(&value[..end]);
        summary.push('…');
        summary
    } else {
        value.to_owned()
    }
}

fn first_text(children: &[Content]) -> Option<&str> {
    children.iter().find_map(|child| match child {
        Content::Text(text, _) => Some(text.as_str()),
        Content::Element(_) => None,
    })
}
