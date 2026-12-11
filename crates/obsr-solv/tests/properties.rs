use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::iter;

use obsr_solv::depsort::{SccMode, depsort, depsort2};
use obsr_solv::expander::{ExpandProblem, ExpandRequest, ExpandResult, Expander, ExpanderConfig};
use obsr_solv::{BinaryInfo, Pool, RepoOrder};
use proptest::prelude::*;

const MAX_GRAPH_NODES: u8 = 10;
type Adjacency = [[bool; MAX_GRAPH_NODES as usize]; MAX_GRAPH_NODES as usize];

#[derive(Debug)]
struct SortCase {
    packages: Vec<u8>,
    dependencies: Vec<(u8, Vec<u8>)>,
    renames: Option<BTreeMap<u8, u8>>,
}

fn sort_case() -> impl Strategy<Value = SortCase> {
    (0..=MAX_GRAPH_NODES).prop_flat_map(|nodes| {
        // Targets may be outside the node universe or simply absent from the input.
        let targets = 0..nodes + 2;
        let packages = prop::collection::vec(0..nodes.max(1), 0..=2 * usize::from(nodes));
        let rows = prop::collection::vec(
            prop::collection::vec(targets.clone(), 0..=6),
            usize::from(nodes),
        );
        let renames = prop::option::of(prop::collection::btree_map(
            targets.clone(),
            targets.clone(),
            0..=targets.len(),
        ));
        (packages, rows, renames).prop_map(move |(packages, rows, renames)| SortCase {
            packages,
            dependencies: (0..nodes).zip(rows).collect(),
            renames,
        })
    })
}

fn adjacency(case: &SortCase, listed: &BTreeSet<u8>) -> Adjacency {
    let mut edges = Adjacency::default();
    for (from, dependencies) in &case.dependencies {
        if !listed.contains(from) {
            continue;
        }
        for dep in dependencies {
            let to = case
                .renames
                .as_ref()
                .and_then(|map| map.get(dep))
                .unwrap_or(dep);
            if from != to && listed.contains(to) {
                edges[usize::from(*from)][usize::from(*to)] = true;
            }
        }
    }
    edges
}

fn transitive_closure(mut reaches: Adjacency, listed: &BTreeSet<u8>) -> Adjacency {
    // Warshall's algorithm does not depend on the implementation's DFS or edge cuts.
    for via in listed.iter().copied().map(usize::from) {
        let onward = reaches[via];
        for row in reaches.iter_mut().filter(|row| row[via]) {
            for (reaches_target, via_reaches_target) in row.iter_mut().zip(onward) {
                *reaches_target |= via_reaches_target;
            }
        }
    }
    reaches
}

fn nontrivial_components(reaches: &Adjacency, listed: &BTreeSet<u8>) -> Vec<Vec<u8>> {
    let reaches = |from: u8, to: u8| reaches[usize::from(from)][usize::from(to)];
    let mut components = Vec::new();
    for &node in listed {
        let mut members = listed
            .iter()
            .copied()
            .filter(|&other| reaches(node, other) && reaches(other, node));
        // Emit a component once, starting from its smallest member.
        if members.next() == Some(node) {
            components.push(iter::once(node).chain(members).collect());
        }
    }
    components
}

const PACKAGE_NAMES: [&str; 8] = ["p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7"];
const CAPABILITIES: [&str; 4] = ["c0", "c1", "c2", "c3"];

#[derive(Debug)]
struct ExpansionCase {
    packages: Vec<BinaryInfo>,
    preference: Vec<String>,
    requests: Vec<&'static str>,
    shuffled: Vec<&'static str>,
}

fn plain_dependency(package_count: usize) -> impl Strategy<Value = &'static str> {
    prop_oneof![
        6 => (0..package_count).prop_map(|index| PACKAGE_NAMES[index]),
        4 => (0..CAPABILITIES.len()).prop_map(|index| CAPABILITIES[index]),
        1 => Just("missing"),
    ]
}

fn expansion_case() -> impl Strategy<Value = ExpansionCase> {
    (1..=PACKAGE_NAMES.len()).prop_flat_map(|package_count| {
        let package_fields = (
            prop::collection::btree_set(0..CAPABILITIES.len(), 0..=CAPABILITIES.len()),
            prop::collection::vec(plain_dependency(package_count), 0..=3),
        );
        let packages = prop::collection::vec(package_fields, package_count).prop_map(|fields| {
            fields
                .into_iter()
                .enumerate()
                .map(|(index, (provides, requires))| BinaryInfo {
                    name: PACKAGE_NAMES[index].to_owned(),
                    arch: "noarch".to_owned(),
                    version: "1".to_owned(),
                    provides: provides
                        .into_iter()
                        .map(|index| CAPABILITIES[index].to_owned())
                        .collect(),
                    requires: requires.into_iter().map(str::to_owned).collect(),
                    ..BinaryInfo::default()
                })
                .collect()
        });
        let preference =
            prop::collection::vec((0..package_count, any::<bool>()), 0..=package_count).prop_map(
                |entries| {
                    entries
                        .into_iter()
                        .map(|(index, disfavor)| {
                            let name = PACKAGE_NAMES[index];
                            if disfavor {
                                format!("-{name}")
                            } else {
                                name.to_owned()
                            }
                        })
                        .collect()
                },
            );
        let requests = prop::collection::vec(plain_dependency(package_count), 1..=5)
            .prop_flat_map(|requests| (Just(requests.clone()), Just(requests).prop_shuffle()));
        (packages, preference, requests).prop_map(|(packages, preference, (requests, shuffled))| {
            ExpansionCase {
                packages,
                preference,
                requests,
                shuffled,
            }
        })
    })
}

fn expand(
    packages: &[BinaryInfo],
    config: &ExpanderConfig,
    requests: &[&str],
) -> Result<ExpandResult, Vec<ExpandProblem>> {
    let mut pool = Pool::new();
    pool.repo_from_data("property", packages)
        .expect("load generated repository");
    pool.create_whatprovides(RepoOrder::Ordered)
        .expect("index generated repository");
    let expander = Expander::new(&mut pool, config);
    let request =
        ExpandRequest::from_args(iter::once("--directdepsend--").chain(requests.iter().copied()));
    expander.expand(&mut pool, &request)
}

proptest! {
    #[test]
    fn dependency_sort_preserves_graph_contracts(case in sort_case()) {
        let forward: HashMap<_, _> = case.dependencies.iter().cloned().collect();
        let reverse: HashMap<_, _> = case.dependencies.iter().rev().cloned().collect();
        let forward_map = case.renames.as_ref().map(|map| {
            map.iter().map(|(&from, &to)| (from, to)).collect::<HashMap<_, _>>()
        });
        let reverse_map = case.renames.as_ref().map(|map| {
            map.iter().rev().map(|(&from, &to)| (from, to)).collect::<HashMap<_, _>>()
        });
        let listed: BTreeSet<_> = case.packages.iter().copied().collect();
        let identity: HashMap<_, _> = listed.iter().map(|&package| (package, package)).collect();

        let modes = [SccMode::Cycles, SccMode::Sccs, SccMode::Both];
        let [cycles, sccs, both] =
            modes.map(|mode| depsort(&forward, forward_map.as_ref(), &case.packages, mode));
        for (mode, result) in modes.into_iter().zip([&cycles, &sccs, &both]) {
            prop_assert_eq!(&result.order, &cycles.order, "mode {:?}", mode);
            prop_assert_eq!(
                &depsort(&reverse, reverse_map.as_ref(), &case.packages, mode),
                result,
                "mode {:?} with maps constructed in reverse",
                mode,
            );
            prop_assert_eq!(
                &depsort2(&forward, forward_map.as_ref(), Some(&identity), &case.packages, mode),
                result,
                "mode {:?} with an identity source map",
                mode,
            );
        }

        let mut sorted_order: Vec<_> = cycles.order.iter().map(|&&node| node).collect();
        sorted_order.sort_unstable();
        prop_assert_eq!(sorted_order, listed.iter().copied().collect::<Vec<_>>());

        let edges = adjacency(&case, &listed);
        let reaches = transitive_closure(edges, &listed);
        let mut positions = [0; MAX_GRAPH_NODES as usize];
        for (position, &&node) in cycles.order.iter().enumerate() {
            positions[usize::from(node)] = position;
        }
        for (from, row) in edges.iter().enumerate() {
            for (to, &edge) in row.iter().enumerate() {
                if edge && !reaches[to][from] {
                    prop_assert!(positions[to] < positions[from], "{} must precede {}", to, from);
                }
            }
        }

        let expected_sccs = nontrivial_components(&reaches, &listed);
        let mut reported_sccs: Vec<_> = sccs.cycles.iter().map(|members| {
            let mut members: Vec<_> = members.iter().map(|&&node| node).collect();
            members.sort_unstable();
            members
        }).collect();
        reported_sccs.sort_unstable();
        prop_assert_eq!(&reported_sccs, &expected_sccs);

        if expected_sccs.is_empty() {
            prop_assert!(cycles.cycles.is_empty());
            prop_assert!(both.cycles.is_empty());
        } else {
            prop_assert!(!cycles.cycles.is_empty());
            let expected_both = sccs.cycles.iter().map(Vec::as_slice)
                .chain(iter::once(&[] as &[_]))
                .chain(cycles.cycles.iter().map(Vec::as_slice));
            prop_assert!(
                both.cycles.iter().map(Vec::as_slice).eq(expected_both),
                "expected SCCs, empty separator, and broken cycles: {:?}, {:?}, got {:?}",
                sccs.cycles,
                cycles.cycles,
                both.cycles,
            );
        }
    }

    #[test]
    fn expansion_is_invariant_to_indirect_request_order(case in expansion_case()) {
        let config = ExpanderConfig {
            prefer: case.preference,
            ..ExpanderConfig::default()
        };
        let original = expand(&case.packages, &config, &case.requests);
        let shuffled = expand(&case.packages, &config, &case.shuffled);
        match (original, shuffled) {
            (Ok(mut original), Ok(mut shuffled)) => {
                for packages in [&mut original.packages, &mut shuffled.packages] {
                    packages.sort_unstable();
                    prop_assert!(packages.windows(2).all(|pair| pair[0] != pair[1]));
                }
                prop_assert_eq!(original.packages, shuffled.packages);
            }
            (Err(mut original), Err(mut shuffled)) => {
                // Sort for comparison without discarding repeated problems.
                original.sort_by_cached_key(ToString::to_string);
                shuffled.sort_by_cached_key(ToString::to_string);
                prop_assert_eq!(original, shuffled);
            }
            (original, shuffled) => prop_assert_eq!(original, shuffled),
        }
    }
}
