use std::collections::HashMap;
use std::ops::Range;

#[derive(Clone, Copy)]
pub(super) struct Match {
    pub a: usize,
    pub b: usize,
    pub len: usize,
}

/// Return difflib's matching blocks, ending with an empty block at the end of both inputs.
pub(super) fn matching_blocks(a: &[&[u8]], b: &[&[u8]]) -> Vec<Match> {
    let mut positions: HashMap<&[u8], Vec<usize>> = HashMap::new();
    let popularity_limit = (b.len() >= 200).then(|| b.len() / 100 + 1);
    for (index, &line) in b.iter().enumerate() {
        let occurrences = positions.entry(line).or_default();
        if popularity_limit.is_none_or(|limit| occurrences.len() <= limit) {
            occurrences.push(index);
        }
    }
    // Popular lines cannot seed a match, but can extend one in either direction.
    if let Some(limit) = popularity_limit {
        positions.retain(|_, occurrences| occurrences.len() <= limit);
    }

    let mut blocks = Vec::new();
    let mut pending = vec![(0..a.len(), 0..b.len())];
    let mut lengths = if positions.is_empty() {
        Vec::new()
    } else {
        vec![(0, 0); b.len()]
    };
    while let Some((a_range, b_range)) = pending.pop() {
        let best = longest_match(a, b, &positions, &mut lengths, &a_range, &b_range);
        if best.len == 0 {
            continue;
        }
        if a_range.start < best.a && b_range.start < best.b {
            pending.push((a_range.start..best.a, b_range.start..best.b));
        }
        let a_end = best.a + best.len;
        let b_end = best.b + best.len;
        if a_end < a_range.end && b_end < b_range.end {
            pending.push((a_end..a_range.end, b_end..b_range.end));
        }
        blocks.push(best);
    }

    blocks.sort_unstable_by_key(|block| (block.a, block.b));
    let mut count = 0;
    for index in 0..blocks.len() {
        let block = blocks[index];
        if count > 0 {
            let previous = &mut blocks[count - 1];
            if previous.a + previous.len == block.a && previous.b + previous.len == block.b {
                previous.len += block.len;
                continue;
            }
        }
        blocks[count] = block;
        count += 1;
    }
    blocks.truncate(count);
    blocks.push(Match {
        a: a.len(),
        b: b.len(),
        len: 0,
    });
    blocks
}

fn longest_match(
    a: &[&[u8]],
    b: &[&[u8]],
    positions: &HashMap<&[u8], Vec<usize>>,
    lengths: &mut [(usize, usize)],
    a_range: &Range<usize>,
    b_range: &Range<usize>,
) -> Match {
    let mut best = Match {
        a: a_range.start,
        b: b_range.start,
        len: 0,
    };
    if !positions.is_empty() {
        // A length from an earlier search must not be reused in this search.
        lengths[b_range.clone()].fill((0, 0));
        for (offset, line) in a[a_range.clone()].iter().enumerate() {
            let i = a_range.start + offset;
            let Some(occurrences) = positions.get(line) else {
                continue;
            };
            let first = occurrences.partition_point(|&j| j < b_range.start);
            let end = occurrences.partition_point(|&j| j < b_range.end);
            // Go backwards so the preceding column still holds the previous row's value.
            for &j in occurrences[first..end].iter().rev() {
                let mut len = 1;
                if j > b_range.start && lengths[j - 1].0 == i {
                    len += lengths[j - 1].1;
                }
                lengths[j] = (i + 1, len);
                let start = (i + 1 - len, j + 1 - len);
                if len > best.len || (len == best.len && start < (best.a, best.b)) {
                    best = Match {
                        a: start.0,
                        b: start.1,
                        len,
                    };
                }
            }
        }
    }
    while best.a > a_range.start && best.b > b_range.start && a[best.a - 1] == b[best.b - 1] {
        best.a -= 1;
        best.b -= 1;
        best.len += 1;
    }
    while best.a + best.len < a_range.end
        && best.b + best.len < b_range.end
        && a[best.a + best.len] == b[best.b + best.len]
    {
        best.len += 1;
    }
    best
}
