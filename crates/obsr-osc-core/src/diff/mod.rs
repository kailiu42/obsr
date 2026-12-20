//! Byte-oriented, difflib-compatible source diffs for osc.

mod matcher;
mod remote;
mod unified;

pub use remote::{DiffSource, ServerDiff, ServerDiffFormat};
pub use unified::unified_diff;

use std::io::Write as _;

pub(crate) const BINARY_SAMPLE_SIZE: usize = 4096;
const INDEX_RULE: &[u8] = b"===================================================================\n";
const NO_NEWLINE: &[u8] = b"\n\\ No newline at end of file\n";

/// Detect binary files from the first 4096 bytes, using the OBS heuristic.
#[must_use]
pub fn is_binary(content: &[u8]) -> bool {
    let content = &content[..content.len().min(BINARY_SAMPLE_SIZE)];
    let mut controls = 0;
    for &byte in content {
        match byte {
            0 => return true,
            1..=7 | 14..=31 => controls += 1,
            _ => {}
        }
    }
    controls * 40 > content.len()
}

/// Create the diff of a stored source file against its working copy, without the index header.
#[must_use]
pub fn source_file_diff(name: &str, revision: &str, old: &[u8], new: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    let old = (!is_binary(old)).then_some(old);
    let new = (old.is_some() && !is_binary(new)).then_some(new);
    append_source_diff(&mut output, name, revision, old, new);
    output
}

pub(crate) fn append_source_diff(
    output: &mut Vec<u8>,
    name: &str,
    revision: &str,
    old: Option<&[u8]>,
    new: Option<&[u8]>,
) {
    let (Some(old), Some(new)) = (old, new) else {
        writeln!(output, "Binary file '{name}' has changed.").expect("writing to Vec cannot fail");
        return;
    };
    if old != new {
        let old_label = format!("{name}\t(revision {revision})");
        let new_label = format!("{name}\t(working copy)");
        unified::append_unified_diff(output, old, new, old_label.as_bytes(), new_label.as_bytes());
    }
}

pub(crate) fn append_index(output: &mut Vec<u8>, name: &str) {
    writeln!(output, "Index: {name}").expect("writing to Vec cannot fail");
    output.extend_from_slice(INDEX_RULE);
}

pub(crate) fn append_line(output: &mut Vec<u8>, prefix: u8, line: &[u8]) {
    output.push(prefix);
    output.extend_from_slice(line);
    if !line.ends_with(b"\n") {
        output.extend_from_slice(NO_NEWLINE);
    }
}
