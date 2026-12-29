// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
};

use obsr_proto::builder::v1;

use super::{Bootstrap, ValidationError};

pub(super) fn installable(dep: &v1::Dependency) -> bool {
    !dep.flags
        .as_ref()
        .is_some_and(|f| f.noinstall == Some(true))
}

pub(super) fn bootstrap(
    plan: &v1::InstallPlan,
    deps: &HashMap<u64, &v1::Dependency>,
    original: &[v1::Dependency],
    project_kvm: bool,
) -> Result<Bootstrap, ValidationError> {
    let preinstall = directive(plan.preinstall.as_ref(), deps, original, false, |flags| {
        flags.preinstall == Some(true)
    })?;
    let vminstall = directive(
        plan.vminstall.as_ref(),
        deps,
        original,
        project_kvm,
        |flags| flags.vminstall == Some(true),
    )?;
    let runscripts = if plan.runscripts.is_none() {
        preinstall.clone()
    } else {
        directive(plan.runscripts.as_ref(), deps, original, false, |_| false)?
    };
    Ok(Bootstrap {
        preinstall,
        vminstall,
        runscripts,
    })
}

fn directive(
    list: Option<&v1::BootstrapList>,
    deps: &HashMap<u64, &v1::Dependency>,
    original: &[v1::Dependency],
    project_boot: bool,
    enabled: impl Fn(&v1::DependencyFlags) -> bool,
) -> Result<Vec<u64>, ValidationError> {
    let Some(list) = list else {
        return Ok(original
            .iter()
            .filter(|dep| installable(dep) && dep.flags.as_ref().is_some_and(&enabled))
            .map(|dep| dep.object_id)
            .collect());
    };
    if list.object_ids.len()
        > if project_boot {
            super::MAX_INPUT_COUNT
        } else {
            deps.len()
        }
    {
        return Err(ValidationError::Invalid("bootstrap list length"));
    }
    let capacity = list.object_ids.len().min(deps.len());
    let mut seen = HashSet::with_capacity(capacity);
    let mut unique = Vec::with_capacity(capacity);
    for id in &list.object_ids {
        let dep = deps
            .get(id)
            .filter(|dep| installable(dep))
            .ok_or(ValidationError::Reference("bootstrap directive"))?;
        if seen.insert(*id) {
            unique.push(*id);
        } else if !project_boot
            || !dep.nevra.as_ref().is_some_and(|nevra| {
                matches!(nevra.name.as_str(), "kernel-obs-build" | "obsr-guest-agent")
            })
        {
            return Err(ValidationError::Duplicate("bootstrap directive"));
        }
    }
    Ok(unique)
}

pub(super) fn stable_order(
    deps: &[v1::Dependency],
    prerequisites: &[Vec<usize>],
) -> Result<Vec<usize>, ValidationError> {
    if deps.len() != prerequisites.len() {
        return Err(ValidationError::DependencyGraph);
    }
    let active: Vec<_> = deps.iter().map(installable).collect();
    let active_count = active.iter().filter(|&&install| install).count();
    let mut missing = vec![0; deps.len()];
    let mut dependents = vec![Vec::new(); deps.len()];
    let mut last_seen = vec![usize::MAX; deps.len()];
    for (node, required) in prerequisites.iter().enumerate() {
        for &prereq in required {
            let Some(&prereq_active) = active.get(prereq) else {
                return Err(ValidationError::DependencyGraph);
            };
            if active[node] && prereq_active && last_seen[prereq] != node {
                last_seen[prereq] = node;
                missing[node] += 1;
                dependents[prereq].push(node);
            }
        }
    }
    let mut ready: BinaryHeap<_> = missing
        .iter()
        .zip(&active)
        .enumerate()
        .filter_map(|(i, (&count, &install))| (install && count == 0).then_some(Reverse(i)))
        .collect();
    let mut order = Vec::with_capacity(active_count);
    while let Some(Reverse(index)) = ready.pop() {
        order.push(index);
        for &node in &dependents[index] {
            missing[node] -= 1;
            if missing[node] == 0 {
                ready.push(Reverse(node));
            }
        }
    }
    // Preserve the original order for the unresolved tail, including nodes
    // blocked by a cycle; the native RPM transaction orders those packages.
    order.extend(
        missing
            .into_iter()
            .enumerate()
            .filter_map(|(index, count)| (count != 0).then_some(index)),
    );
    Ok(order)
}
