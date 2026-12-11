//! Byte-oriented operations on OBS build metadata.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::iter;

const CHECKSUM_LEN: usize = 32;
const PATH_OFFSET: usize = CHECKSUM_LEN + 2;

/// The cycle pruning policy used to generate metadata.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum GenMetaAlgo {
    /// Drop cycle lines before deduplicating metadata.
    #[default]
    Legacy,
    /// Include cycle lines in deduplication so they can suppress equal-depth alternatives.
    CycleAware,
}

/// Metadata in the two input formats supported by OBS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetaInput<'a> {
    /// Individual byte strings; [`add_meta`] uses only the first entry.
    Lines(&'a [&'a [u8]]),
    /// Newline-delimited bytes, optionally ending in a newline.
    Text(&'a [u8]),
}

/// A malformed entry encountered while processing metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MetaError {
    /// The zero-based input line lacks a checksum field, two spaces, or a path.
    InvalidLine {
        /// Position in the input slice.
        index: usize,
    },
    /// An examined entry in the left input is empty.
    EmptyLeftLine {
        /// Position in the left input slice.
        index: usize,
    },
    /// An examined entry in the right array input is empty.
    EmptyRightLine {
        /// Position in the right input slice.
        index: usize,
    },
}

impl fmt::Display for MetaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLine { index } => write!(f, "invalid metadata line at index {index}"),
            Self::EmptyLeftLine { index } => write!(f, "empty left metadata line at index {index}"),
            Self::EmptyRightLine { index } => {
                write!(f, "empty right metadata line at index {index}")
            }
        }
    }
}

impl Error for MetaError {}

#[derive(Clone, Copy, Eq, PartialEq)]
enum LineState {
    Live,
    Pruned,
    ViaCycle,
}

struct MetaLine<'a> {
    bytes: &'a [u8],
    leaf: &'a [u8],
    depth: usize,
    state: LineState,
}

/// Prunes and sorts metadata lines of the form `checksum  package/path`.
///
/// Path depth sorts first, then the path and full line in byte order. Duplicate
/// checksum/leaf pairs use the first line in this order, subject to the selected
/// cycle pruning policy. The returned lines borrow from `input`.
///
/// # Errors
///
/// Returns [`MetaError::InvalidLine`] if any line is shorter than 35 bytes or
/// lacks the two spaces after the 32-byte checksum field.
pub fn gen_meta<'a>(
    subpackages: &[&[u8]],
    input: &[&'a [u8]],
    algo: GenMetaAlgo,
) -> Result<Vec<&'a [u8]>, MetaError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let subpackages: HashSet<_> = subpackages.iter().map(|name| c_string(name)).collect();
    let mut cycle_packages = HashSet::new();
    let mut lines = Vec::with_capacity(input.len());
    for (index, &bytes) in input.iter().enumerate() {
        let bytes = c_string(bytes);
        if bytes.len() <= PATH_OFFSET || bytes[CHECKSUM_LEN..PATH_OFFSET] != *b"  " {
            return Err(MetaError::InvalidLine { index });
        }
        let mut path = bytes[PATH_OFFSET..].split(|&byte| byte == b'/');
        let head = path.next().expect("metadata contains a path");
        let mut leaf = head;
        let mut depth = 0;
        let mut state = if subpackages.contains(head) {
            LineState::Pruned
        } else {
            LineState::Live
        };
        for component in path {
            leaf = component;
            depth += 1;
            if state == LineState::Live && subpackages.contains(component) {
                state = LineState::Pruned;
                cycle_packages.insert(head);
            }
        }
        lines.push(MetaLine {
            bytes,
            leaf,
            depth,
            state,
        });
    }

    if !cycle_packages.is_empty() {
        for line in &mut lines {
            if line.depth != 0
                && (algo == GenMetaAlgo::CycleAware || line.state == LineState::Live)
                && line.bytes[PATH_OFFSET..]
                    .split(|&byte| byte == b'/')
                    .skip(1)
                    .any(|component| cycle_packages.contains(component))
            {
                line.state = LineState::ViaCycle;
            }
        }
    }

    // Equal full lines have identical pruning state and are interchangeable.
    lines.sort_unstable_by(|a, b| {
        a.depth
            .cmp(&b.depth)
            .then_with(|| a.bytes[PATH_OFFSET..].cmp(&b.bytes[PATH_OFFSET..]))
            .then_with(|| a.bytes.cmp(b.bytes))
    });
    let mut representatives = HashMap::<_, usize>::with_capacity(lines.len());
    for index in 0..lines.len() {
        let line = &lines[index];
        if line.state == LineState::Pruned
            || (line.state == LineState::ViaCycle && algo == GenMetaAlgo::Legacy)
        {
            continue;
        }
        match representatives.entry((&line.bytes[..CHECKSUM_LEN], line.leaf)) {
            Entry::Vacant(entry) => {
                entry.insert(index);
            }
            Entry::Occupied(entry) => {
                if line.state == LineState::ViaCycle {
                    let depth = line.depth;
                    let previous = &mut lines[*entry.get()];
                    if previous.state == LineState::Live && previous.depth == depth {
                        previous.state = LineState::Pruned;
                    }
                }
                lines[index].state = LineState::Pruned;
            }
        }
    }
    Ok(lines
        .into_iter()
        .filter(|line| line.state == LineState::Live)
        .map(|line| line.bytes)
        .collect())
}

/// Appends one dependency's metadata under `bin`, replacing its first path with `bin` itself.
///
/// An array input supplies only its first element, which may itself contain newline-delimited
/// metadata. Lines without a path are skipped. If the first usable line's rebased path ends
/// in `/packid`, nothing is appended.
pub fn add_meta(
    output: &mut Vec<Vec<u8>>,
    input: MetaInput<'_>,
    bin: &[u8],
    packid: Option<&[u8]>,
) {
    let text = match input {
        MetaInput::Lines(lines) => match lines.first() {
            Some(line) => line,
            None => return,
        },
        MetaInput::Text(text) => text,
    };
    let bin = c_string(bin);
    let packid = packid.map(c_string).filter(|id| !id.is_empty());
    let mut first = true;
    for line in c_string(text).split(|&byte| byte == b'\n') {
        if line.len() <= PATH_OFFSET {
            continue;
        }
        if first && packid.is_some_and(|id| has_rebased_suffix(line, bin, id)) {
            return;
        }
        let len = if first { PATH_OFFSET } else { line.len() + 1 };
        let mut row = Vec::with_capacity(len + bin.len());
        row.extend_from_slice(&line[..PATH_OFFSET]);
        row.extend_from_slice(bin);
        if !first {
            row.push(b'/');
            row.extend_from_slice(&line[PATH_OFFSET..]);
        }
        output.push(row);
        first = false;
    }
}

fn has_rebased_suffix(line: &[u8], bin: &[u8], packid: &[u8]) -> bool {
    line.len() + bin.len() > packid.len()
        && line[PATH_OFFSET..]
            .iter()
            .rev()
            .chain(iter::once(&b'/'))
            .chain(bin.iter().rev())
            .chain(line[..PATH_OFFSET].iter().rev())
            .zip(packid.iter().rev().chain(iter::once(&b'/')))
            .all(|(left, right)| left == right)
}

/// Returns the depth of the first difference between a metadata array and another input.
///
/// Equal inputs return zero. A difference at the first entry returns one; a
/// later difference returns two plus the smaller slash count of the differing
/// lines, or the slash count of the sole line if one input has ended.
///
/// # Errors
///
/// Returns an empty-line error if a compared array entry is empty. Array entries
/// after the first difference, or opposite an entirely empty input, are not compared.
pub fn diffdepth_meta(left: &[&[u8]], right: MetaInput<'_>) -> Result<usize, MetaError> {
    let right_empty = match right {
        MetaInput::Lines(lines) => lines.is_empty(),
        MetaInput::Text(text) => text.is_empty(),
    };
    if left.is_empty() || right_empty {
        return Ok(usize::from(left.is_empty() != right_empty));
    }
    let mut right = match right {
        MetaInput::Lines(_) => right,
        MetaInput::Text(text) => MetaInput::Text(c_string(text)),
    };
    let mut index = 0;
    loop {
        let l1 = checked_line(left, index, MetaError::EmptyLeftLine { index })?;
        let (l2, equal) = match &mut right {
            MetaInput::Lines(lines) => {
                let l2 = checked_line(lines, index, MetaError::EmptyRightLine { index })?;
                (l2, l1 == l2)
            }
            MetaInput::Text(text) => {
                let l2 = (!text.is_empty()).then_some(*text);
                let equal = match l1.and_then(|line| text.strip_prefix(line)) {
                    Some(rest @ []) | Some([b'\n', rest @ ..]) => {
                        *text = rest;
                        true
                    }
                    _ => false,
                };
                (l2, equal)
            }
        };
        if l1.is_none() && l2.is_none() {
            return Ok(0);
        }
        if !equal {
            return Ok(if index == 0 {
                1
            } else {
                l1.into_iter().chain(l2).map(line_depth).min().unwrap_or(0)
            });
        }
        index += 1;
    }
}

fn checked_line<'a>(
    lines: &[&'a [u8]],
    index: usize,
    error: MetaError,
) -> Result<Option<&'a [u8]>, MetaError> {
    match lines.get(index).copied().map(c_string) {
        Some([]) => Err(error),
        line => Ok(line),
    }
}

fn line_depth(line: &[u8]) -> usize {
    2 + line
        .iter()
        .take_while(|&&byte| byte != b'\n')
        .filter(|&&byte| byte == b'/')
        .count()
}

// The XS operations use NUL-terminated strings even for byte strings from Perl.
fn c_string(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}
