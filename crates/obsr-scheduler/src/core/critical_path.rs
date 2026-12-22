//! Weighted critical paths through package dependency graphs.

const MAX_TAIL: u64 = i64::MAX as u64;
const UNSEEN: usize = 0;
const EMITTED: usize = usize::MAX;

fn add_duration(a: u64, b: u64) -> u64 {
    a.saturating_add(b).min(MAX_TAIL)
}

struct Frame {
    node: usize,
    low: usize,
    next_edge: usize,
    stack_start: usize,
}

impl Frame {
    fn enter(
        node: usize,
        offsets: &[usize],
        discovery: &mut [usize],
        serial: &mut usize,
        stack: &mut Vec<usize>,
    ) -> Self {
        *serial += 1;
        discovery[node] = *serial;
        let stack_start = stack.len();
        stack.push(node);
        Self {
            node,
            low: *serial,
            next_edge: offsets[node],
            stack_start,
        }
    }
}

/// Returns the weighted longest downstream path starting at each vertex.
///
/// `seconds` gives the cost of each vertex. Edges point from an upstream vertex
/// to a downstream vertex, using zero-based indices into `seconds`. The path
/// includes its starting vertex. A strongly connected component counts as one
/// step with the sum of its members' costs; all its members have the same tail.
/// Results saturate at `i64::MAX`. Self-loops and parallel edges do not change
/// the result. Time and space are O(V + E).
///
/// # Panics
///
/// Panics if an edge endpoint is outside `seconds`.
#[must_use]
pub fn tails(seconds: &[u64], edges: &[(u32, u32)]) -> Vec<u64> {
    if edges.is_empty() {
        return seconds.iter().map(|&cost| cost.min(MAX_TAIL)).collect();
    }

    // Count and prefix-sum the row sizes, then fill from each row's end so
    // the same offsets become row starts without a second cursor array.
    let mut offsets = vec![0; seconds.len() + 1];
    let (row_starts, sentinel) = offsets.split_at_mut(seconds.len());
    for &(from, _) in edges {
        row_starts[from as usize] += 1;
    }
    let mut end = 0;
    for offset in &mut *row_starts {
        end += *offset;
        *offset = end;
    }
    let mut targets = vec![0; edges.len()];
    for &(from, to) in edges.iter().rev() {
        let offset = &mut row_starts[from as usize];
        *offset -= 1;
        targets[*offset] = to;
    }
    sentinel[0] = end;

    let mut discovery = vec![UNSEEN; seconds.len()];
    // While a vertex is active, its slot holds its best downstream emitted
    // tail. Once its component is emitted the slot holds the final answer.
    let mut result = vec![0_u64; seconds.len()];
    let mut serial = 0;
    let mut stack = Vec::new();
    let mut frames = Vec::new();

    for root in 0..seconds.len() {
        if discovery[root] != UNSEEN {
            continue;
        }
        frames.push(Frame::enter(
            root,
            &offsets,
            &mut discovery,
            &mut serial,
            &mut stack,
        ));
        while let Some(frame) = frames.last_mut() {
            let node = frame.node;
            if frame.next_edge < offsets[node + 1] {
                let target = targets[frame.next_edge] as usize;
                frame.next_edge += 1;
                match discovery[target] {
                    UNSEEN => frames.push(Frame::enter(
                        target,
                        &offsets,
                        &mut discovery,
                        &mut serial,
                        &mut stack,
                    )),
                    EMITTED => result[node] = result[node].max(result[target]),
                    index => frame.low = frame.low.min(index),
                }
                continue;
            }

            let low = frame.low;
            let stack_start = frame.stack_start;
            frames.pop();
            // Tarjan emits components in reverse topological order, so all
            // exits have already contributed without a separate component graph.
            if low == discovery[node] {
                let members = &stack[stack_start..];
                let mut weight = 0_u64;
                let mut downstream = 0;
                for &member in members {
                    weight = add_duration(weight, seconds[member]);
                    downstream = downstream.max(result[member]);
                }
                let tail = add_duration(weight, downstream);
                for &member in members {
                    discovery[member] = EMITTED;
                    result[member] = tail;
                }
                stack.truncate(stack_start);
                if let Some(parent) = frames.last() {
                    result[parent.node] = result[parent.node].max(tail);
                }
            } else if let Some(parent) = frames.last_mut() {
                // The child is still open: it contributes to the parent's
                // component, not to a separate downstream tail.
                parent.low = parent.low.min(low);
            }
        }
    }

    result
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod verification;
