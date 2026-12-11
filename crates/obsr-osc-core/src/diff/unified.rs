use std::io::Write as _;
use std::ops::Range;

use super::{NO_NEWLINE, append_line, matcher};

const CONTEXT: usize = 3;

#[derive(Clone)]
struct Opcode {
    a: Range<usize>,
    b: Range<usize>,
    equal: bool,
}

/// Create a unified diff with three context lines and osc's missing-newline markers.
#[must_use]
pub fn unified_diff(old: &[u8], new: &[u8], old_label: &[u8], new_label: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    if old != new {
        append_unified_diff(&mut output, old, new, old_label, new_label);
    }
    output
}

pub(super) fn append_unified_diff(
    output: &mut Vec<u8>,
    old: &[u8],
    new: &[u8],
    old_label: &[u8],
    new_label: &[u8],
) {
    let original_len = output.len();
    let old: Vec<_> = old.split_inclusive(|&byte| byte == b'\n').collect();
    let new: Vec<_> = new.split_inclusive(|&byte| byte == b'\n').collect();
    let blocks = matcher::matching_blocks(&old, &new);
    let mut ops = Vec::with_capacity(blocks.len());
    let (mut a, mut b) = (0, 0);
    for block in blocks {
        if a != block.a || b != block.b {
            ops.push(Opcode {
                a: a..block.a,
                b: b..block.b,
                equal: false,
            });
        }
        a = block.a + block.len;
        b = block.b + block.len;
        if block.len > 0 {
            ops.push(Opcode {
                a: block.a..a,
                b: block.b..b,
                equal: true,
            });
        }
    }

    // Only the leading/trailing edge of an equal block belongs to a neighboring hunk.
    if let Some(op) = ops.first_mut().filter(|op| op.equal) {
        op.a.start = op.a.end - op.a.len().min(CONTEXT);
        op.b.start = op.b.end - op.b.len().min(CONTEXT);
    }
    if let Some(op) = ops.last_mut().filter(|op| op.equal) {
        op.a.end = op.a.start + op.a.len().min(CONTEXT);
        op.b.end = op.b.start + op.b.len().min(CONTEXT);
    }

    output.extend_from_slice(b"--- ");
    output.extend_from_slice(old_label.strip_suffix(b" ").unwrap_or(old_label));
    output.extend_from_slice(b"\n+++ ");
    output.extend_from_slice(new_label.strip_suffix(b" ").unwrap_or(new_label));
    output.push(b'\n');

    let mut start = 0;
    for end in 0..ops.len() {
        if ops[end].equal && ops[end].a.len() > 2 * CONTEXT {
            let op = ops[end].clone();
            ops[end].a.end = op.a.start + CONTEXT;
            ops[end].b.end = op.b.start + CONTEXT;
            append_hunk(output, &ops[start..=end], &old, &new);
            ops[end].a = op.a.end - CONTEXT..op.a.end;
            ops[end].b = op.b.end - CONTEXT..op.b.end;
            start = end;
        }
    }
    append_hunk(output, &ops[start..], &old, &new);

    if output[original_len..].ends_with(NO_NEWLINE) {
        // osc leaves the marker unterminated when it is the final unified-diff line.
        output.pop();
    }
}

fn append_hunk(output: &mut Vec<u8>, ops: &[Opcode], old: &[&[u8]], new: &[&[u8]]) {
    let (Some(first), Some(last)) = (ops.first(), ops.last()) else {
        return;
    };
    output.extend_from_slice(b"@@ -");
    append_range(output, first.a.start, last.a.end);
    output.extend_from_slice(b" +");
    append_range(output, first.b.start, last.b.end);
    output.extend_from_slice(b" @@\n");
    for op in ops {
        if op.equal {
            for &line in &old[op.a.clone()] {
                append_line(output, b' ', line);
            }
        } else {
            for &line in &old[op.a.clone()] {
                append_line(output, b'-', line);
            }
            for &line in &new[op.b.clone()] {
                append_line(output, b'+', line);
            }
        }
    }
}

fn append_range(output: &mut Vec<u8>, start: usize, end: usize) {
    match end - start {
        0 => write!(output, "{start},0"),
        1 => write!(output, "{}", start + 1),
        len => write!(output, "{},{len}", start + 1),
    }
    .expect("writing to Vec cannot fail");
}
