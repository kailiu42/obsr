//! Pure validation and file transformations for source links.

pub(crate) mod changes;
pub(crate) mod merge3;
pub(crate) mod patch;
pub(crate) mod patchspec;
pub(crate) mod spec;

pub(crate) fn merge_file(
    name: &str,
    base: &[u8],
    mine: &[u8],
    theirs: &[u8],
) -> Result<Vec<u8>, String> {
    fn binary(input: &[u8]) -> bool {
        input
            .iter()
            .take(4096)
            .any(|byte| matches!(*byte, 0..=8 | 14..=31))
    }
    if name.ends_with(".obscpio") || [base, mine, theirs].into_iter().any(binary) {
        return Err(format!("conflict in file {name}"));
    }
    for input in [base, mine, theirs] {
        patch::check_text(input).map_err(|error| format!("{name}: {error}"))?;
    }
    if name.ends_with(".changes")
        && let Ok(merged) = changes::merge(base, mine, theirs)
    {
        return Ok(merged);
    }
    merge3::merge(base, mine, theirs).map_err(|_| format!("conflict in file {name}"))
}

pub(crate) fn topadd(mut spec: Vec<u8>, text: &str) -> Result<Vec<u8>, String> {
    patch::check_text(&spec)?;
    let spec_newline = !spec.is_empty() && !spec.ends_with(b"\n");
    let text_newline = !text.is_empty() && !text.ends_with('\n');
    let length = text.len() + usize::from(text_newline) + spec.len() + usize::from(spec_newline);
    if length > patch::MAX_BYTES {
        return Err("spec exceeds the source link size limit".to_owned());
    }
    if spec_newline {
        spec.push(b'\n');
    }
    if text.is_empty() {
        return Ok(spec);
    }
    let mut result = Vec::with_capacity(length);
    result.extend_from_slice(text.as_bytes());
    if text_newline {
        result.push(b'\n');
    }
    result.extend(spec);
    patch::check_text(&result)?;
    Ok(result)
}
