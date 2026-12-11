use std::ops::Range;

use similar::{Algorithm, DiffOp, DiffTag, capture_diff_slices};

use super::patch::{TextOutput, check_text};

/// Merges line edits against a common base, refusing overlapping changes with different results.
pub(crate) fn merge(base: &[u8], mine: &[u8], theirs: &[u8]) -> Result<Vec<u8>, String> {
    for input in [base, mine, theirs] {
        check_text(input)?;
    }
    if mine == base {
        return Ok(theirs.to_vec());
    }
    if theirs == base || mine == theirs {
        return Ok(mine.to_vec());
    }

    let base: Vec<_> = base.split_inclusive(|&b| b == b'\n').collect();
    let mine: Vec<_> = mine.split_inclusive(|&b| b == b'\n').collect();
    let theirs: Vec<_> = theirs.split_inclusive(|&b| b == b'\n').collect();
    let left_edits = edits(&base, &mine);
    let right_edits = edits(&base, &theirs);
    let mut a = left_edits.as_slice();
    let mut b = right_edits.as_slice();
    let mut output = TextOutput::default();
    let mut cursor = 0;
    loop {
        let (range, lines, chosen) = match (a.first(), b.first()) {
            (None, None) => break,
            (Some(left), Some(right))
                if !before(&left.old_range(), &right.old_range())
                    && !before(&right.old_range(), &left.old_range()) =>
            {
                let start = left.old_range().start.min(right.old_range().start);
                let mut end = left.old_range().end.max(right.old_range().end);
                let (mut left_count, mut right_count) = (1, 1);
                // Extend the common region over any edits it overlaps on either side.
                loop {
                    let previous_end = end;
                    take_overlaps(a, &mut left_count, &mut end);
                    take_overlaps(b, &mut right_count, &mut end);
                    if end == previous_end {
                        break;
                    }
                }
                let range = start..end;
                let left = &a[..left_count];
                let right = &b[..right_count];
                if !render(&base, &mine, left, range.clone()).eq(render(
                    &base,
                    &theirs,
                    right,
                    range.clone(),
                )) {
                    return Err(format!("conflicting edits at line {}", start + 1));
                }
                a = &a[left_count..];
                b = &b[right_count..];
                (range, mine.as_slice(), left)
            }
            (Some(left), Some(right)) if before(&left.old_range(), &right.old_range()) => {
                let (chosen, rest) = a.split_at(1);
                a = rest;
                (left.old_range(), mine.as_slice(), chosen)
            }
            (_, Some(right)) => {
                let (chosen, rest) = b.split_at(1);
                b = rest;
                (right.old_range(), theirs.as_slice(), chosen)
            }
            (Some(left), None) => {
                let (chosen, rest) = a.split_at(1);
                a = rest;
                (left.old_range(), mine.as_slice(), chosen)
            }
        };
        for line in base[cursor..range.start].iter().copied().chain(render(
            &base,
            lines,
            chosen,
            range.clone(),
        )) {
            output.line(line)?;
        }
        cursor = range.end;
    }
    for line in &base[cursor..] {
        output.line(line)?;
    }
    Ok(output.finish())
}

fn edits(base: &[&[u8]], side: &[&[u8]]) -> Vec<DiffOp> {
    let mut edits = capture_diff_slices(Algorithm::Myers, base, side);
    edits.retain(|op| op.tag() != DiffTag::Equal);
    edits
}

fn before(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.end < b.start || (a.end == b.start && !(a.is_empty() && b.is_empty()))
}

fn take_overlaps(edits: &[DiffOp], count: &mut usize, end: &mut usize) {
    while let Some(next) = edits.get(*count) {
        let range = next.old_range();
        if range.start >= *end {
            break;
        }
        *end = (*end).max(range.end);
        *count += 1;
    }
}

fn render<'a>(
    base: &'a [&'a [u8]],
    side: &'a [&'a [u8]],
    edits: &'a [DiffOp],
    region: Range<usize>,
) -> impl Iterator<Item = &'a [u8]> {
    let mut cursor = region.start;
    let end = edits.last().map_or(cursor, |op| op.old_range().end);
    edits
        .iter()
        .flat_map(move |op| {
            let old = op.old_range();
            let unchanged = &base[cursor..old.start];
            cursor = old.end;
            unchanged.iter().chain(&side[op.new_range()])
        })
        .chain(&base[end..region.end])
        .copied()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::merge;
    use crate::link::patch::property_config;

    proptest! {
        #![proptest_config(property_config())]
        #[test]
        fn equal_or_unmodified_side_does_not_conflict(base in "[a-d\n]{0,90}", side in "[a-d\n]{0,90}") {
            let base = base.as_bytes();
            let side = side.as_bytes();
            for (mine, theirs) in [(base, side), (side, base), (side, side)] {
                prop_assert_eq!(merge(base, mine, theirs).map_err(TestCaseError::fail)?, side);
            }
        }
    }

    #[test]
    fn combines_independent_adjacent_and_identical_edits() -> Result<(), String> {
        let base = b"one\ntwo\nthree\nfour\nfive";
        let mine = b"ONE\ntwo\nthree\nFOUR\nfive";
        let theirs = b"one\nTWO\nthree\nFOUR\nfive";
        assert_eq!(merge(base, mine, theirs)?, b"ONE\nTWO\nthree\nFOUR\nfive");
        Ok(())
    }

    #[test]
    fn divergent_insertions_at_the_same_position_conflict() {
        assert!(merge(b"same\n", b"first\nsame\n", b"second\nsame\n").is_err());
    }

    #[test]
    fn insertion_at_a_deletion_boundary_is_preserved() -> Result<(), String> {
        assert_eq!(merge(b"a\nb\n", b"b\n", b"insert\na\nb\n")?, b"insert\nb\n");
        Ok(())
    }

    #[test]
    fn a_replacement_conflicts_with_an_insertion_inside_its_range() {
        assert!(
            merge(
                b"one\ntwo\nthree\n",
                b"ONE\nTWO\nthree\n",
                b"one\ninsert\ntwo\nthree\n"
            )
            .is_err()
        );
    }
}
