//! OBS dependency sorting and cycle reporting.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::Hash;
use std::iter;

/// Selects how cycles are reported, without changing the package order.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum SccMode {
    /// Report each cycle encountered while breaking edges.
    #[default]
    Cycles,
    /// Report only the original graph's nontrivial strongly connected components.
    Sccs,
    /// Report components, then an empty separator, then the cycles broken during sorting.
    Both,
}

/// The dependency order and the requested cycle information.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepSortResult<T> {
    /// Distinct input packages, with dependencies first except where a cycle was broken.
    pub order: Vec<T>,
    /// Cycle records in traversal order. An acyclic graph yields no records in any mode.
    pub cycles: Vec<Vec<T>>,
}

/// Orders packages by their dependencies, applying an optional dependency-name map.
///
/// The first occurrence of each input package establishes its position for traversal.
/// Unlisted targets, self-dependencies, and repeated targets are ignored. For a given
/// package, dependencies are visited in reverse of their first appearance.
#[must_use]
pub fn depsort<'a, T: Eq + Hash>(
    dependencies: &HashMap<T, Vec<T>>,
    dependency_map: Option<&HashMap<T, T>>,
    packages: &'a [T],
    mode: SccMode,
) -> DepSortResult<&'a T> {
    depsort2(dependencies, dependency_map, None, packages, mode)
}

/// Orders packages after resolving dependencies against their source-package names.
///
/// Dependency names are first translated by `dependency_map`. The translated name
/// resolves to every input package with that source name, in input order before
/// reversing the dependency traversal. Packages absent from `package_to_source`
/// retain their own names as lookup targets.
#[must_use]
pub fn depsort2<'a, T: Eq + Hash>(
    dependencies: &HashMap<T, Vec<T>>,
    dependency_map: Option<&HashMap<T, T>>,
    package_to_source: Option<&HashMap<T, T>>,
    packages: &'a [T],
    mode: SccMode,
) -> DepSortResult<&'a T> {
    if packages.len() < 2 {
        return DepSortResult {
            order: packages.iter().collect(),
            cycles: Vec::new(),
        };
    }
    let (names, edges) =
        dependency_graph(dependencies, dependency_map, package_to_source, packages);
    sort_graph(&names, edges, mode)
}

fn dependency_graph<'a, T: Eq + Hash>(
    dependencies: &HashMap<T, Vec<T>>,
    dependency_map: Option<&HashMap<T, T>>,
    package_to_source: Option<&HashMap<T, T>>,
    packages: &'a [T],
) -> (Vec<&'a T>, Vec<Vec<usize>>) {
    let mut names = Vec::with_capacity(packages.len());
    let mut targets = HashMap::with_capacity(packages.len());
    for package in packages {
        if let Entry::Vacant(entry) = targets.entry(package) {
            entry.insert(names.len());
            names.push(package);
        }
    }

    // Chain members of a source group in input order without a separate allocation
    // per source. The original hash probe encounters equal source names in this order.
    let mut next_alias = Vec::new();
    if let Some(package_to_source) = package_to_source.filter(|map| !map.is_empty()) {
        targets.clear();
        next_alias.resize(names.len(), None);
        for (node, &package) in names.iter().enumerate().rev() {
            let source = package_to_source.get(package).unwrap_or(package);
            next_alias[node] = targets.insert(source, node);
        }
    }

    let mut edges = Vec::with_capacity(names.len());
    let mut last_seen_from = vec![None; names.len()];
    for (from, &package) in names.iter().enumerate() {
        let mut row = Vec::new();
        if let Some(deps) = dependencies.get(package) {
            for dep in deps {
                let dep = dependency_map.and_then(|map| map.get(dep)).unwrap_or(dep);
                let mut target = targets.get(dep).copied();
                while let Some(to) = target {
                    if from != to && last_seen_from[to] != Some(from) {
                        last_seen_from[to] = Some(from);
                        row.push(to);
                    }
                    target = next_alias.get(to).copied().flatten();
                }
            }
        }
        edges.push(row);
    }
    (names, edges)
}

#[derive(Clone, Copy)]
enum VisitState {
    Unseen,
    Active { marker: usize },
    Done,
}

enum Task {
    Visit(usize),
    Finish(usize),
}

fn sort_graph<'a, T>(
    packages: &[&'a T],
    mut edges: Vec<Vec<usize>>,
    mode: SccMode,
) -> DepSortResult<&'a T> {
    let mut order = Vec::with_capacity(packages.len());
    let mut cycles = Vec::new();
    let mut states = vec![VisitState::Unseen; packages.len()];
    let mut todo: Vec<_> = (0..packages.len()).rev().map(Task::Visit).collect();
    let mut first_cycle = true;
    while let Some(task) = todo.pop() {
        let node = match task {
            Task::Visit(node) => node,
            Task::Finish(node) => {
                states[node] = VisitState::Done;
                order.push(packages[node]);
                continue;
            }
        };
        match states[node] {
            VisitState::Done => {}
            VisitState::Unseen => {
                let marker = todo.len();
                let mut pending = edges[node]
                    .iter()
                    .copied()
                    .filter(|&target| !matches!(states[target], VisitState::Done));
                if let Some(first) = pending.next() {
                    todo.push(Task::Finish(node));
                    todo.extend(iter::once(first).chain(pending).map(Task::Visit));
                    states[node] = VisitState::Active { marker };
                } else {
                    states[node] = VisitState::Done;
                    order.push(packages[node]);
                }
            }
            VisitState::Active { marker } => {
                if first_cycle && mode != SccMode::Cycles {
                    append_sccs(&edges, packages, &mut cycles);
                    if mode == SccMode::Both {
                        cycles.push(Vec::new());
                    }
                }
                first_cycle = false;

                // Finish markers describe the active path; queued sibling visits do not
                // belong to the cycle. Restart at its first vertex after cutting the first edge.
                let mut members = todo[marker + 1..].iter().filter_map(|task| match task {
                    Task::Finish(member) => Some(*member),
                    Task::Visit(_) => None,
                });
                let child = members.next().expect("self-edges were removed");
                let mut cycle = (mode != SccMode::Sccs).then(Vec::new);
                for member in [node, child].into_iter().chain(members) {
                    states[member] = VisitState::Unseen;
                    if let Some(cycle) = &mut cycle {
                        cycle.push(packages[member]);
                    }
                }
                if let Some(cycle) = cycle {
                    cycles.push(cycle);
                }
                let edge = edges[node]
                    .iter()
                    .position(|&target| target == child)
                    .expect("the first step on the active path is an edge");
                edges[node].remove(edge);
                todo.truncate(marker);
                todo.push(Task::Visit(node));
            }
        }
    }
    DepSortResult { order, cycles }
}

const UNSEEN: usize = 0;
const COMPLETE: usize = usize::MAX;

struct SccFrame {
    node: usize,
    index: usize,
    next_edge: usize,
    connected: bool,
}

impl SccFrame {
    fn enter(node: usize, index: &mut usize, low: &mut [usize]) -> Self {
        *index += 1;
        low[node] = *index;
        Self {
            node,
            index: *index,
            next_edge: 0,
            connected: false,
        }
    }

    fn connect(&mut self, target_low: usize, low: &mut [usize]) {
        self.connected = true;
        low[self.node] = low[self.node].min(target_low);
    }
}

fn append_sccs<'a, T>(edges: &[Vec<usize>], packages: &[&'a T], cycles: &mut Vec<Vec<&'a T>>) {
    let mut low = vec![UNSEEN; edges.len()];
    let mut index = 0;
    let mut frames = Vec::new();
    let mut pending = Vec::new();
    for (node, row) in edges.iter().enumerate() {
        if row.is_empty() {
            low[node] = COMPLETE;
        }
    }
    for root in 0..edges.len() {
        if low[root] != UNSEEN {
            continue;
        }
        frames.push(SccFrame::enter(root, &mut index, &mut low));
        while let Some(frame) = frames.last_mut() {
            let node = frame.node;
            if let Some(&target) = edges[node].get(frame.next_edge) {
                frame.next_edge += 1;
                match low[target] {
                    UNSEEN => frames.push(SccFrame::enter(target, &mut index, &mut low)),
                    COMPLETE => {}
                    target_low => frame.connect(target_low, &mut low),
                }
                continue;
            }

            let node_low = low[node];
            let is_root = node_low == frame.index;
            let connected = frame.connected;
            frames.pop();
            if !is_root {
                if let Some(parent) = frames.last_mut() {
                    parent.connect(node_low, &mut low);
                }
            } else if connected {
                // Upstream walks open vertices forward from the SCC root rather
                // than emitting them in Tarjan stack-pop order.
                let mut component = Vec::new();
                pending.push(node);
                while let Some(member) = pending.pop() {
                    if low[member] == COMPLETE {
                        continue;
                    }
                    low[member] = COMPLETE;
                    component.push(packages[member]);
                    pending.extend(
                        edges[member]
                            .iter()
                            .rev()
                            .copied()
                            .filter(|&target| !matches!(low[target], UNSEEN | COMPLETE)),
                    );
                }
                cycles.push(component);
            } else {
                low[node] = COMPLETE;
            }
        }
    }
}
