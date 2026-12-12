use std::collections::{BTreeMap, BTreeSet};

use obsr_model::types::{
    Arch, BlockMode, LinkedBuildMode, MultibuildName, PackageCode, ProjectKind, RebuildMode,
    RepoName,
};
use obsr_scheduler::core::check::checkpkgs;
use obsr_scheduler::core::rebuild::MetaComparison;
use obsr_scheduler::core::{Decision, Dependency, PackageInput, PrpaInput, Recipe};
use proptest::prelude::*;

fn package(name: &str) -> MultibuildName {
    MultibuildName::try_from(name).expect("valid fixture package name")
}

fn package_input(meta: MetaComparison<'_>) -> PackageInput<'_> {
    PackageInput {
        recipe: Recipe::Rpm,
        meta: Some(meta),
        ..PackageInput::default()
    }
}

fn input<'a>(
    arch: &'a Arch,
    repository: &'a RepoName,
    excludebuild: &'a BTreeSet<String>,
) -> PrpaInput<'a> {
    PrpaInput {
        arch,
        repository,
        project_kind: ProjectKind::Standard,
        flags: &[],
        block: BlockMode::All,
        rebuild: RebuildMode::Transitive,
        linked_build: LinkedBuildMode::Off,
        now: 0,
        packages: BTreeMap::new(),
        order: &[],
        cycles: &[],
        excludebuild,
        onlybuild: None,
    }
}

proptest! {
    #[test]
    fn package_and_component_insertion_order_does_not_change_decisions(
        ranks in prop::collection::vec((any::<u32>(), any::<bool>(), 1_usize..5, 1_usize..5), 2..9)
    ) {
        // Each independent component contains a cycle. Changing its presentation
        // must not change which members bootstrap before the others.
        let names: Vec<_> = (0..ranks.len())
            .map(|i| [package(&format!("a{i}")), package(&format!("b{i}"))])
            .collect();
        let deps: Vec<_> = names.iter().map(|[a, b]| {
            [(b, "b-bin"), (a, "a-bin")].map(|(source, binary)| [Dependency {
                binary,
                source,
                local: true,
                remote_notready: false,
            }])
        }).collect();
        let mut indices: Vec<_> = (0..ranks.len()).collect();
        indices.sort_by_key(|&i| ranks[i].0);
        let assemble = |indices: &[usize], shuffle: bool| {
            let mut packages = BTreeMap::new();
            let mut cycles = Vec::new();
            let mut order = Vec::new();
            for &i in indices {
                let (_, reversed, a_depth, b_depth) = ranks[i];
                let pair = if shuffle && reversed { [1, 0] } else { [0, 1] };
                let cycle = pair.map(|j| names[i][j].clone()).to_vec();
                order.extend(cycle.iter().cloned());
                cycles.push(cycle);
                for j in pair {
                    packages.insert(names[i][j].clone(), PackageInput {
                        dependencies: &deps[i][j],
                        ..package_input(MetaComparison::Changed {
                            depth: [a_depth, b_depth][j],
                            packagechange: &[],
                        })
                    });
                }
            }
            (packages, cycles, order)
        };
        let canonical: Vec<_> = (0..ranks.len()).collect();
        let (packages, cycles, order) = assemble(&canonical, false);
        let (shuffled_packages, shuffled_cycles, shuffled_order) = assemble(&indices, true);
        let arch = Arch::try_from("x86_64").expect("valid architecture");
        let repo = RepoName::try_from("standard").expect("valid repository");
        let excluded = BTreeSet::new();
        let original = PrpaInput { packages, cycles: &cycles, order: &order, ..input(&arch, &repo, &excluded) };
        let shuffled = PrpaInput {
            packages: shuffled_packages,
            cycles: &shuffled_cycles,
            order: &shuffled_order,
            ..input(&arch, &repo, &excluded)
        };
        prop_assert_eq!(checkpkgs(&original), checkpkgs(&shuffled));
    }

    #[test]
    fn adding_an_unrelated_package_does_not_change_existing_decisions(
        first_builds in any::<bool>(),
        rank in 0_usize..3,
        local in any::<bool>(),
        remote_notready in any::<bool>(),
    ) {
        let [a, b, extra] = ["a", "b", "extra"].map(package);
        let arch = Arch::try_from("x86_64").expect("valid architecture");
        let repo = RepoName::try_from("standard").expect("valid repository");
        let deps = [Dependency { binary: "a-bin", source: &a, local, remote_notready }];
        let excluded = BTreeSet::new();
        let order = [a.clone(), b.clone()];
        let mut original = PrpaInput {
            packages: BTreeMap::from([
                (a.clone(), package_input(if first_builds { MetaComparison::Missing } else { MetaComparison::Unchanged })),
                (b.clone(), PackageInput { dependencies: &deps, ..package_input(MetaComparison::Missing) }),
            ]),
            order: &order,
            ..input(&arch, &repo, &excluded)
        };
        let before = checkpkgs(&original);
        let mut order = order.to_vec();
        order.insert(rank, extra.clone());
        original.order = &order;
        original.packages.insert(extra.clone(), package_input(MetaComparison::Missing));
        let mut after = checkpkgs(&original);
        after.decisions.remove(&extra);
        prop_assert_eq!(before.decisions, after.decisions);
    }

    #[test]
    fn unchanged_metadata_never_enqueues(
        last_failed in any::<bool>(),
        rebuild in prop_oneof![
            Just(RebuildMode::Local),
            Just(RebuildMode::Direct),
            Just(RebuildMode::Transitive),
        ],
        now in any::<i64>(),
    ) {
        let name = package("source");
        let arch = Arch::try_from("x86_64").expect("valid architecture");
        let repo = RepoName::try_from("standard").expect("valid repository");
        let excluded = BTreeSet::new();
        let input = PrpaInput {
            rebuild,
            now,
            packages: BTreeMap::from([(
                name.clone(),
                PackageInput { last_failed, ..package_input(MetaComparison::Unchanged) },
            )]),
            ..input(&arch, &repo, &excluded)
        };
        let result = checkpkgs(&input);
        let expected = if last_failed { PackageCode::Failed } else { PackageCode::Succeeded };
        let actual = match &result.decisions[&name] {
            Decision::Status(status) => Some(&status.code),
            _ => None,
        };
        prop_assert_eq!(actual, Some(&expected));
    }
}
