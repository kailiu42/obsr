//! Run with `cargo run -p obsr-scheduler --release --example critical_path`.
//! Optionally pass package counts after `--` to run smaller cases.

use std::collections::HashMap;
use std::hint::black_box;
use std::time::Instant;

use obsr_scheduler::core::critical_path::tails;
use obsr_solv::depsort::{SccMode, depsort2};

const DEPENDENCIES_PER_PACKAGE: u32 = 200;

fn measure(count: u32) {
    let anchors = DEPENDENCIES_PER_PACKAGE.min(count / 2);
    let ring_size = count / 4;
    let ring = anchors..anchors + ring_size;
    let edge_capacity = (count - anchors) as usize * anchors as usize + ring_size as usize;
    let mut edges = Vec::with_capacity(edge_capacity);
    for downstream in anchors..count {
        // Dense acyclic dependencies. Each ring member also depends on its
        // predecessor, giving depsort2 just one cycle to break.
        let in_ring = ring.contains(&downstream);
        let boundary = if in_ring { anchors } else { downstream };
        edges.extend((boundary - anchors..boundary).map(|upstream| (upstream, downstream)));
        if in_ring && ring_size > 1 {
            let predecessor = if downstream == ring.start {
                ring.end - 1
            } else {
                downstream - 1
            };
            edges.push((predecessor, downstream));
        }
    }
    let edge_count = edges.len();

    let seconds = vec![1; count as usize];
    let start = Instant::now();
    let weighted = black_box(tails(&seconds, &edges));
    let tail_time = start.elapsed();
    drop(weighted);

    // The same edges are grouped by dependent and reversed to match depsort2's
    // input convention. Exclude preparation time from both measurements.
    let dependencies: HashMap<u32, Vec<u32>> = edges
        .chunk_by(|left, right| left.1 == right.1)
        .map(|group| {
            (
                group[0].1,
                group.iter().map(|&(upstream, _)| upstream).collect(),
            )
        })
        .collect();
    drop(edges);
    let packages: Vec<_> = (0..count).collect();
    let start = Instant::now();
    let sorted = black_box(depsort2(
        &dependencies,
        None,
        None,
        &packages,
        SccMode::Sccs,
    ));
    let depsort_time = start.elapsed();
    drop(sorted);

    println!(
        "{count:>6} packages {edge_count:>9} edges | tails {tail_time:>9.2?} | depsort2 {depsort_time:>9.2?}"
    );
}

fn main() -> Result<(), std::num::ParseIntError> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().is_none() {
        for count in [10_000, 20_000, 40_000] {
            measure(count);
        }
    } else {
        for count in args {
            measure(count.parse()?);
        }
    }
    Ok(())
}
