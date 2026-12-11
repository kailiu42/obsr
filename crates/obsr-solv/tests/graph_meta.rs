use std::collections::HashMap;

use obsr_solv::depsort::{SccMode, depsort, depsort2};
use obsr_solv::meta::{GenMetaAlgo, MetaError, MetaInput, add_meta, diffdepth_meta, gen_meta};

#[test]
fn depsort_visits_last_dependency_first_and_ignores_unknown_and_repeated_names() {
    let packages = ["root", "left", "right", "leaf", "extra", "left"];
    let deps = HashMap::from([
        ("root", vec!["left", "right", "left", "external", "root"]),
        ("left", vec!["leaf"]),
        ("right", vec!["leaf"]),
    ]);

    let result = depsort(&deps, None, &packages, SccMode::Both);
    assert_eq!(
        result.order,
        [&"leaf", &"right", &"left", &"root", &"extra"]
    );
    assert!(result.cycles.is_empty());
}

#[test]
fn depsort_breaks_the_first_edge_and_reports_cycles_for_each_mode() {
    let packages = ["a", "b", "c", "alone"];
    let deps = HashMap::from([("a", vec!["b", "c"]), ("b", vec!["c"]), ("c", vec!["a"])]);
    let scc = vec![&"a", &"b", &"c"];
    let broken = vec![&"a", &"c"];
    for (mode, cycles) in [
        (SccMode::Cycles, vec![broken.clone(), scc.clone()]),
        (SccMode::Sccs, vec![scc.clone()]),
        (SccMode::Both, vec![scc.clone(), vec![], broken, scc]),
    ] {
        let result = depsort(&deps, None, &packages, mode);
        assert_eq!(result.order, [&"a", &"c", &"b", &"alone"], "{mode:?}");
        assert_eq!(result.cycles, cycles, "{mode:?}");
    }
}

#[test]
fn depsort2_expands_one_source_to_all_input_packages_in_input_order() {
    let packages = ["root", "sub-a", "sub-b", "unmapped"];
    let deps = HashMap::from([("root", vec!["runtime", "src", "unmapped"])]);
    let dep_to_source = HashMap::from([("runtime", "src")]);
    let package_to_source =
        HashMap::from([("sub-a", "src"), ("sub-b", "src"), ("not-in-input", "src")]);

    let result = depsort2(
        &deps,
        Some(&dep_to_source),
        Some(&package_to_source),
        &packages,
        SccMode::Cycles,
    );
    assert_eq!(result.order, [&"unmapped", &"sub-b", &"sub-a", &"root"]);
    assert!(result.cycles.is_empty());
}

// Independent reachability oracle, as in Perl-BSSolv t/cycles.t.
#[test]
fn cycles_random_graph_matches_mutual_reachability() {
    const N: usize = 10_000;
    let names: Vec<_> = (0..N).map(|n| format!("{n:04}")).collect();
    let packages: Vec<_> = names.iter().map(String::as_str).collect();
    let identity: HashMap<_, _> = packages.iter().copied().map(|name| (name, name)).collect();
    let mut edges = vec![Vec::new(); N];
    let mut reverse = vec![Vec::new(); N];

    let mut state = (7_u64 << 16) | 0x330e;
    let mut pick = || {
        state = state.wrapping_mul(0x5_deec_e66d).wrapping_add(11) & ((1 << 48) - 1);
        usize::try_from((state * 10_000) >> 48).expect("indices fit usize")
    };
    for _ in 0..N {
        let (from, to) = (pick(), pick());
        if from != to {
            edges[from].push(to);
            reverse[to].push(from);
        }
    }
    for targets in &mut edges {
        targets.sort_unstable();
        targets.dedup();
    }
    let deps = packages
        .iter()
        .copied()
        .zip(
            edges
                .iter()
                .map(|row| row.iter().map(|&n| packages[n]).collect()),
        )
        .collect();
    let result = depsort2(
        &deps,
        Some(&identity),
        Some(&identity),
        &packages,
        SccMode::Sccs,
    );
    let mut actual: Vec<Vec<_>> = result
        .cycles
        .iter()
        .map(|cycle| cycle.iter().map(|&&name| name).collect())
        .collect();
    for cycle in &mut actual {
        cycle.sort_unstable();
    }
    actual.sort_unstable();

    let mut forward_seen = vec![0; N];
    let mut reverse_seen = vec![0; N];
    let mut classified = vec![false; N];
    let mut forward = Vec::new();
    let mut backward = Vec::new();
    let mut expected = Vec::new();
    for start in 0..N {
        if classified[start] || edges[start].is_empty() || reverse[start].is_empty() {
            continue;
        }
        reach(start, &edges, &mut forward_seen, &mut forward);
        reach(start, &reverse, &mut reverse_seen, &mut backward);
        let mut component = Vec::new();
        for &node in &forward {
            if reverse_seen[node] == start + 1 {
                classified[node] = true;
                component.push(packages[node]);
            }
        }
        if component.len() > 1 {
            component.sort_unstable();
            expected.push(component);
        }
    }
    assert!(
        !expected.is_empty(),
        "the graph must exercise SCC reporting"
    );
    assert_eq!(actual, expected);
}

fn reach(start: usize, edges: &[Vec<usize>], seen: &mut [usize], nodes: &mut Vec<usize>) {
    nodes.clear();
    nodes.push(start);
    let stamp = start + 1;
    seen[start] = stamp;
    let mut next = 0;
    while let Some(&from) = nodes.get(next) {
        next += 1;
        for &to in &edges[from] {
            if seen[to] != stamp {
                seen[to] = stamp;
                nodes.push(to);
            }
        }
    }
}

// Each case compares arrays and joined text in both directions, as in t/diffdepth.t.
#[test]
fn diffdepth_matches_upstream_cases() {
    const DWZ: &[u8] = b"bbb1f01d98683e5cad6f396ae49ce66c  dwz";
    const AAA: &[u8] = b"bbb1f01d98683e5cad6f396ae49ce66c  aaa";
    const ABA: &[u8] = b"bbb1f01d98683e5cad6f396ae49ce66c  aba";
    const XX: &[u8] = b"bbb1f01d98683e5cad6f396ae49ce66c  aaa/xx";
    const YY: &[u8] = b"bbb1f01d98683e5cad6f396ae49ce66c  aaa/yy";

    let check = |name, a: &[&[u8]], b: &[&[u8]], depth| {
        for (left, right) in [(a, b), (b, a)] {
            let joined: Vec<_> = right
                .iter()
                .flat_map(|row| row.iter().copied().chain(std::iter::once(b'\n')))
                .collect();
            for input in [MetaInput::Lines(right), MetaInput::Text(&joined)] {
                assert_eq!(diffdepth_meta(left, input), Ok(depth), "{name}: {input:?}");
            }
        }
    };

    check("empty1", &[], &[], 0);
    check("empty2", &[DWZ], &[], 1);
    check("identical1", &[DWZ], &[DWZ], 0);
    check("empty3", &[], &[DWZ], 1);
    check("one aaa", &[DWZ, AAA], &[DWZ], 2);
    check("identical aaa", &[DWZ, AAA], &[DWZ, AAA], 0);
    check("different aaa", &[DWZ, ABA], &[DWZ, AAA], 2);
    check("different aaa/xx", &[DWZ, ABA, XX], &[DWZ, ABA], 3);
    check(
        "different aaa/xx 2",
        &[DWZ, ABA, XX, YY],
        &[DWZ, ABA, YY],
        3,
    );
}

#[test]
fn diffdepth_preserves_text_boundaries_and_only_validates_examined_array_entries() {
    assert_eq!(diffdepth_meta(&[b"a\nb"], MetaInput::Text(b"a\nb")), Ok(0));
    assert_eq!(
        diffdepth_meta(&[b"a", b"b/c"], MetaInput::Text(b"a\n\n")),
        Ok(2)
    );
    assert_eq!(
        diffdepth_meta(&[b"a", b"b/c"], MetaInput::Lines(&[b"a", b"b/c/d"])),
        Ok(3)
    );
    assert_eq!(
        diffdepth_meta(&[b"a", b""], MetaInput::Lines(&[b"b", b""])),
        Ok(1)
    );
    assert_eq!(
        diffdepth_meta(&[b"a", b""], MetaInput::Text(b"a\n")),
        Err(MetaError::EmptyLeftLine { index: 1 })
    );
    assert_eq!(
        diffdepth_meta(&[b"a"], MetaInput::Lines(&[b"a", b"\0tail"])),
        Err(MetaError::EmptyRightLine { index: 1 })
    );
}

#[test]
fn gen_meta_sorts_and_deduplicates_by_checksum_and_leaf() {
    let lines: &[&[u8]] = &[
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  other/\xff",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  from/z",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  delta/lib",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  z",
        b"0123456789bbbbbbbbbbbbbbbbbbbbbb  alpha/lib",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  alpha/lib",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  own",
    ];
    let expected: &[&[u8]] = &[
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  z",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  alpha/lib",
        b"0123456789bbbbbbbbbbbbbbbbbbbbbb  alpha/lib",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  other/\xff",
    ];
    assert_eq!(
        gen_meta(&[b"own"], lines, GenMetaAlgo::Legacy).expect("well-formed metadata"),
        expected,
    );
    assert_eq!(
        gen_meta(&[], &[lines[0], b"not metadata"], GenMetaAlgo::Legacy),
        Err(MetaError::InvalidLine { index: 1 }),
    );
}

#[test]
fn gen_meta_distinguishes_cycle_aware_pruning_from_legacy_pruning() {
    let lines: &[&[u8]] = &[
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  cycle/own",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  a/tree/lib",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  z/cycle/lib",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  b/deep/tree/lib",
        b"0123456789bbbbbbbbbbbbbbbbbbbbbb  a/tree/dp/lib",
        b"0123456789bbbbbbbbbbbbbbbbbbbbbb  z/cycle/own/lib",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  a/pkg/foo",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  z/cycle/own/foo",
    ];
    let legacy: &[&[u8]] = &[
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  a/pkg/foo",
        b"0123456789aaaaaaaaaaaaaaaaaaaaaa  a/tree/lib",
        b"0123456789bbbbbbbbbbbbbbbbbbbbbb  a/tree/dp/lib",
    ];
    let cycle_aware: &[&[u8]] = &[b"0123456789aaaaaaaaaaaaaaaaaaaaaa  a/pkg/foo"];
    for (algo, expected) in [
        (GenMetaAlgo::Legacy, legacy),
        (GenMetaAlgo::CycleAware, cycle_aware),
    ] {
        assert_eq!(
            gen_meta(&[b"own"], lines, algo).expect("well-formed metadata"),
            expected,
            "{algo:?}",
        );
    }
}

#[test]
fn add_meta_rebases_the_first_good_line_and_uses_only_the_first_array_entry() {
    let text = b"too short\n\
        0123456789aaaaaaaaaaaaaaaaaaaaaa  src/base\n\
        0123456789bbbbbbbbbbbbbbbbbbbbbb  child/\xff\n";
    let mut output = vec![b"existing".to_vec()];
    add_meta(
        &mut output,
        MetaInput::Lines(&[text, b"0123456789aaaaaaaaaaaaaaaaaaaaaa  ignored"]),
        b"binary",
        Some(b"other"),
    );
    assert_eq!(
        output,
        [
            b"existing".as_slice(),
            b"0123456789aaaaaaaaaaaaaaaaaaaaaa  binary",
            b"0123456789bbbbbbbbbbbbbbbbbbbbbb  binary/child/\xff",
        ]
    );
}

#[test]
fn add_meta_skips_the_entire_input_when_the_first_good_path_ends_in_packid() {
    let text = b"\n\
        0123456789aaaaaaaaaaaaaaaaaaaaaa  group/src\n\
        0123456789bbbbbbbbbbbbbbbbbbbbbb  child";
    let mut output = vec![b"existing".to_vec()];
    add_meta(&mut output, MetaInput::Text(text), b"binary", Some(b"src"));
    assert_eq!(output, [b"existing".as_slice()]);
    add_meta(&mut output, MetaInput::Text(text), b"binary", Some(b"rc"));
    assert_eq!(
        output,
        [
            b"existing".as_slice(),
            b"0123456789aaaaaaaaaaaaaaaaaaaaaa  binary",
            b"0123456789bbbbbbbbbbbbbbbbbbbbbb  binary/child",
        ]
    );
}
