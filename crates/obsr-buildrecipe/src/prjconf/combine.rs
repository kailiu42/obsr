use bstr::BString;

use super::trim_space_start;
use crate::perl::is_space;

/// Combines configs in precedence order, deferring open `Macros:` sections.
///
/// A leading `FromScratch:` directive discards all preceding configs. Explicitly
/// closed macro blocks remain in place so their surrounding conditions still apply.
#[must_use]
pub fn combine_configs(configs: &[&[u8]]) -> BString {
    let mut output = Vec::new();
    let mut macros = Vec::new();
    for mut config in configs.iter().copied().filter(|config| !config.is_empty()) {
        if from_scratch_prefix(config).is_some() {
            output.clear();
            macros.clear();
        }
        if let Some(rest) = after_last_macro_close(config) {
            if !macros.is_empty() {
                output.extend_from_slice(b"\nMacros:\n");
                output.append(&mut macros);
                output.extend_from_slice(b":Macros\n\n");
            }
            let prefix = &config[..config.len() - rest.len()];
            if rest.is_empty() {
                append_terminated(&mut output, prefix);
            } else {
                output.extend_from_slice(prefix);
            }
            config = rest;
        }
        if let Some((prefix, body)) = last_open_macro_block(config) {
            output.extend_from_slice(prefix);
            append_terminated(&mut macros, body);
        } else {
            append_terminated(&mut output, config);
        }
    }
    if !macros.is_empty() {
        output.extend_from_slice(b"\nMacros:\n");
        output.append(&mut macros);
    }
    output.into()
}

fn append_terminated(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(bytes);
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        output.push(b'\n');
    }
}

/// Returns the prefix before a column-zero `FromScratch:` preceded by no directives.
pub(super) fn from_scratch_prefix(config: &[u8]) -> Option<&[u8]> {
    let mut at_indent = true;
    for (offset, &byte) in config.iter().enumerate() {
        if byte == b'\n' {
            at_indent = true;
        } else if at_indent && !matches!(byte, b' ' | b'\t') {
            // The directive must start in column zero. Perl skips only space
            // and tab before testing the first byte against [^\s#].
            if byte != b'#' && !is_space(byte) {
                return ((offset == 0 || config[offset - 1] == b'\n')
                    && starts_with_ignore_case(&config[offset..], b"FromScratch:"))
                .then_some(&config[..offset]);
            }
            at_indent = false;
        }
    }
    None
}

pub(super) fn after_last_macro_close(config: &[u8]) -> Option<&[u8]> {
    let mut end = config.len();
    for line in config.split_inclusive(|&b| b == b'\n').rev() {
        if trim_space(line).eq_ignore_ascii_case(b":Macros") {
            // Perl's closing-marker match consumes blank lines up to the
            // last line end, leaving the LF before any following content.
            let tail = &config[end - usize::from(line.ends_with(b"\n"))..];
            let Some(next) = tail.iter().position(|&b| !is_space(b)) else {
                return Some(&[]);
            };
            let at = tail[..next].iter().rposition(|&b| b == b'\n')?;
            return Some(&tail[at..]);
        }
        end -= line.len();
    }
    None
}

pub(super) fn last_open_macro_block(config: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut end = config.len();
    for line in config.split_inclusive(|&b| b == b'\n').rev() {
        let start = end - line.len();
        if starts_with_ignore_case(trim_space_start(line), b"Macros:") {
            return Some((&config[..start], &config[end..]));
        }
        end = start;
    }
    None
}

pub(super) fn starts_with_ignore_case(input: &[u8], prefix: &[u8]) -> bool {
    input
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

pub(super) fn trim_space(bytes: &[u8]) -> &[u8] {
    let bytes = trim_space_start(bytes);
    &bytes[..bytes
        .iter()
        .rposition(|&b| !is_space(b))
        .map_or(0, |last| last + 1)]
}
