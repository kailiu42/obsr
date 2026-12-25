// SPDX-License-Identifier: GPL-2.0-or-later

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use anyhow::Result;

use super::{Package, WorkerControl};

pub(super) fn packages(
    packages: &[Package],
    include: impl Fn(&Package) -> bool,
    worker: &WorkerControl<'_>,
) -> Result<Vec<usize>> {
    order(packages, include, || worker.check_running())
}

fn order(
    packages: &[Package],
    include: impl Fn(&Package) -> bool,
    check: impl Fn() -> Result<()>,
) -> Result<Vec<usize>> {
    let mut providers = HashMap::<&str, Option<usize>>::new();
    for (index, package) in packages.iter().enumerate().filter(|(_, pkg)| include(pkg)) {
        check()?;
        for name in std::iter::once(package.info.name.as_str())
            .chain(package.info.provides.iter().map(|item| capability(item)))
        {
            providers
                .entry(name)
                .and_modify(|owner| {
                    if *owner != Some(index) {
                        *owner = None;
                    }
                })
                .or_insert(Some(index));
        }
    }

    let mut pending = vec![0; packages.len()];
    let mut dependents = vec![Vec::new(); packages.len()];
    let mut last_seen = vec![usize::MAX; packages.len()];
    let mut ready = BinaryHeap::new();
    for (index, package) in packages.iter().enumerate().filter(|(_, pkg)| include(pkg)) {
        check()?;
        for item in &package.info.depends {
            // This is ordering, not resolution: versions, alternative
            // providers and unresolved requirements are libalpm's job.
            if let Some(&Some(owner)) = providers.get(capability(item))
                && owner != index
                && last_seen[owner] != index
            {
                last_seen[owner] = index;
                pending[index] += 1;
                dependents[owner].push(index);
            }
        }
        if pending[index] == 0 {
            ready.push(Reverse((!package.early, index)));
        }
    }
    let mut result = Vec::new();
    while let Some(Reverse((_, index))) = ready.pop() {
        check()?;
        result.push(index);
        for &node in &dependents[index] {
            pending[node] -= 1;
            if pending[node] == 0 {
                ready.push(Reverse((!packages[node].early, node)));
            }
        }
    }
    // Run all scriptlets natively in one transaction. Prefer runscripts
    // targets when ready; any cyclic tail goes to libalpm in input order.
    result.extend(
        pending
            .into_iter()
            .enumerate()
            .filter_map(|(index, count)| (count != 0).then_some(index)),
    );
    Ok(result)
}

fn capability(value: &str) -> &str {
    value.split(['=', '>', '<']).next().unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::arch::PackageInfo;

    #[test]
    fn orders_ready_scripts_and_providers_without_resolving_versions_or_cycles() -> Result<()> {
        fn pkg(name: &str, depends: &[&str], provides: &[&str], early: bool) -> Package {
            Package {
                id: 0,
                install: name != "ignored",
                bootstrap: true,
                early,
                info: PackageInfo {
                    debug: false,
                    name: name.into(),
                    version: "1-1".into(),
                    arch: "any".into(),
                    base: None,
                    depends: depends.iter().map(|s| (*s).to_owned()).collect(),
                    provides: provides.iter().map(|s| (*s).to_owned()).collect(),
                },
            }
        }

        let packages = [
            pkg("consumer", &["virtual>=3", "ignored"], &[], true),
            pkg("first", &[], &[], false),
            pkg("provider", &[], &["virtual=1"], false),
            pkg("cycle-a", &["cycle-b"], &[], false),
            pkg("cycle-b", &["cycle-a"], &[], false),
            pkg("ignored", &[], &[], false),
            pkg("early", &[], &[], true),
        ];
        assert_eq!(
            order(&packages, |p| p.install, || Ok(()))?,
            [6, 1, 2, 0, 3, 4]
        );
        Ok(())
    }
}
