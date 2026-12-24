// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{HashMap, VecDeque};

use anyhow::{Result, bail, ensure};

use super::{Package, WorkerControl, control::Relation};

pub(super) enum Stage<'a> {
    Unpack(&'a [usize]),
    Configure(&'a [usize]),
}

pub(super) struct Graph {
    nodes: Vec<Node>,
}

#[derive(Default)]
struct Node {
    pre_depends: Vec<Vec<usize>>,
    depends: Vec<Vec<usize>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Unpacked,
    Configured,
}

struct Provider<'a> {
    index: usize,
    version: Option<&'a str>,
}

impl Graph {
    pub(super) fn new(
        packages: &[Package],
        arch: &str,
        worker: &WorkerControl<'_>,
    ) -> Result<Self> {
        let mut providers: HashMap<&str, Vec<Provider<'_>>> = HashMap::new();
        for (index, package) in packages.iter().enumerate().filter(|(_, pkg)| pkg.install) {
            providers
                .entry(&package.control.name)
                .or_default()
                .push(Provider {
                    index,
                    version: Some(&package.control.version),
                });
        }
        // Prefer a real package over a virtual provider for a given alternative.
        // Among virtual providers preserve the validated input order.
        for (index, package) in packages.iter().enumerate().filter(|(_, pkg)| pkg.install) {
            for provided in &package.control.provides {
                providers.entry(&provided.name).or_default().push(Provider {
                    index,
                    version: provided.provided_version(),
                });
            }
        }
        let nodes = packages
            .iter()
            .enumerate()
            .map(|(index, package)| {
                worker.check_running()?;
                if !package.install {
                    return Ok(Node::default());
                }
                let resolve = |groups: &[Vec<Relation>], pre_depends: bool| {
                    groups
                        .iter()
                        .map(|group| {
                            let mut matches = Vec::new();
                            for relation in group {
                                for provider in providers.get(relation.name.as_str()).into_iter().flatten() {
                                    let control = &packages[provider.index].control;
                                    let architecture = match relation.arch.as_deref() {
                                        Some("any") => control.any_arch,
                                        None | Some("native") => true,
                                        Some(required) => {
                                            control.arch == required
                                                || (control.arch == "all" && arch == required)
                                        }
                                    };
                                    if architecture
                                        && (!pre_depends || provider.index != index)
                                        && relation.accepts(provider.version)?
                                        && !matches.contains(&provider.index)
                                    {
                                        matches.push(provider.index);
                                    }
                                }
                            }
                            ensure!(
                                !matches.is_empty(),
                                "Debian package {} has an unsatisfied {} on {} in the offline install set",
                                package.control.name,
                                if pre_depends { "Pre-Depends" } else { "Depends" },
                                group.iter().map(|relation| relation.name.as_str()).collect::<Vec<_>>().join(" | "),
                            );
                            Ok(matches)
                        })
                        .collect::<Result<Vec<_>>>()
                };
                Ok(Node {
                    pre_depends: resolve(&package.control.pre_depends, true)?,
                    depends: resolve(&package.control.depends, false)?,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self { nodes })
    }

    pub(super) fn prerequisites(&self, selected: impl Fn(usize) -> bool) -> Vec<Vec<usize>> {
        self.nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                if !selected(index) {
                    return Vec::new();
                }
                node.requirements()
                    .filter_map(|alternatives| {
                        alternatives
                            .iter()
                            .copied()
                            .find(|&item| item != index && selected(item))
                    })
                    .collect()
            })
            .collect()
    }

    pub(super) fn install(
        &self,
        packages: &[Package],
        order: &[usize],
        early: &[usize],
        mut execute: impl FnMut(Stage<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut states = vec![State::Pending; self.nodes.len()];
        for &index in early {
            states[index] = State::Configured;
        }
        let mut pending = order.len() - early.len();
        while pending != 0 {
            let unpack: Vec<_> = order
                .iter()
                .copied()
                .filter(|&index| {
                    states[index] == State::Pending
                        && self.nodes[index].pre_depends.iter().all(|group| {
                            group.iter().any(|&item| states[item] == State::Configured)
                        })
                })
                .collect();
            if !unpack.is_empty() {
                for &index in &unpack {
                    states[index] = State::Unpacked;
                }
                execute(Stage::Unpack(&unpack))?;
            }

            // Configure the maximal unpacked set closed over hard dependencies.
            // Keep ordinary Depends cycles together and let dpkg configure them.
            let configure = self.configurable(order, &states);
            if configure.is_empty() {
                let names: Vec<_> = order
                    .iter()
                    .copied()
                    .filter(|&index| states[index] != State::Configured)
                    .map(|index| packages[index].control.name.as_str())
                    .take(10)
                    .collect();
                bail!(
                    "Debian Pre-Depends prevent progress in offline transaction (pending: {})",
                    names.join(", ")
                );
            }
            pending -= configure.len();
            for &index in &configure {
                states[index] = State::Configured;
            }
            execute(Stage::Configure(&configure))?;
        }
        Ok(())
    }

    fn configurable(&self, order: &[usize], states: &[State]) -> Vec<usize> {
        let mut ready: Vec<_> = states
            .iter()
            .map(|&state| state != State::Pending)
            .collect();
        let mut reverse = vec![Vec::new(); states.len()];
        let mut groups = Vec::new();
        let mut blocked = VecDeque::new();
        for &index in order {
            if states[index] != State::Unpacked {
                continue;
            }
            for group in self.nodes[index].requirements() {
                if group.iter().any(|&item| states[item] == State::Configured) {
                    continue;
                }
                let id = groups.len();
                let mut count = 0;
                for &item in group
                    .iter()
                    .filter(|&&item| states[item] == State::Unpacked)
                {
                    reverse[item].push(id);
                    count += 1;
                }
                if count == 0 {
                    blocked.push_back(index);
                }
                groups.push((index, count));
            }
        }
        while let Some(index) = blocked.pop_front() {
            if !std::mem::replace(&mut ready[index], false) {
                continue;
            }
            for &group in &reverse[index] {
                let (dependent, count) = &mut groups[group];
                *count -= 1;
                if *count == 0 {
                    blocked.push_back(*dependent);
                }
            }
        }
        order
            .iter()
            .copied()
            .filter(|&index| ready[index] && states[index] == State::Unpacked)
            .collect()
    }
}

impl Node {
    fn requirements(&self) -> impl Iterator<Item = &[usize]> {
        self.pre_depends
            .iter()
            .chain(&self.depends)
            .map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use crate::driver::Cancellation;

    use super::super::control::Control;
    use super::*;

    #[test]
    fn configures_predependency_cycles_and_respects_noinstall() -> Result<()> {
        let metadata = [
            ("consumer", "Pre-Depends: virtual (= 2) | unrelated\n", true),
            (
                "lib-core",
                "Depends: lib-support\nProvides: virtual (= 2)\n",
                true,
            ),
            ("lib-support", "Depends: lib-core\n", true),
            ("unrelated", "Provides: virtual (= 2)\n", false),
        ];
        let packages = metadata
            .into_iter()
            .enumerate()
            .map(|(index, (name, relations, install))| {
                let control = Control::parse(&format!(
                    "Package: {name}\nVersion: 1\nArchitecture: amd64\n{relations}"
                ))?;
                Ok(Package {
                    id: index as u64,
                    install,
                    control,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let cancellation = Cancellation::default();
        let worker = WorkerControl {
            cancellation: &cancellation,
            output_failed: AtomicBool::new(false),
        };
        let graph = Graph::new(&packages, "amd64", &worker)?;
        let mut observed = Vec::new();
        graph.install(&packages, &[0, 1, 2], &[], |stage| {
            observed.push(match stage {
                Stage::Unpack(packages) => ("unpack", packages.to_vec()),
                Stage::Configure(packages) => ("configure", packages.to_vec()),
            });
            Ok(())
        })?;
        assert_eq!(
            observed,
            [
                ("unpack", vec![1, 2]),
                ("configure", vec![1, 2]),
                ("unpack", vec![0]),
                ("configure", vec![0]),
            ]
        );
        Ok(())
    }
}
