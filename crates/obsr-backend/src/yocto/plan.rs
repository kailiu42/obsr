use std::io::Read;

use obsr_model::{
    types::MultibuildName,
    yocto::{YoctoPackageKind, YoctoPlanOutput},
};

use super::{ArtifactResult, YoctoArtifactError};

/// Compact dependency index, ordered by unit name in both directions.
#[derive(Debug)]
pub struct PlanGraph {
    units: Vec<PlanUnit>,
}

/// The identity and kind of a unit in an installed plan.
#[derive(Debug)]
pub struct PlanUnit {
    pub name: MultibuildName,
    pub kind: YoctoPackageKind,
    edges: Edges,
}

#[derive(Debug, Default)]
struct Edges {
    dependencies: Vec<usize>,
    dependents: Vec<usize>,
}

impl PlanGraph {
    /// All units in sorted name order.
    pub fn units(&self) -> &[PlanUnit] {
        &self.units
    }

    pub fn unit(&self, name: &str) -> Option<&PlanUnit> {
        self.units
            .binary_search_by(|unit| unit.name.as_str().cmp(name))
            .ok()
            .map(|index| &self.units[index])
    }

    /// Sorted, unique direct dependencies. Unknown names yield no edges.
    pub fn dependencies(&self, name: &str) -> impl Iterator<Item = &str> {
        self.neighbors(name, |edges| &edges.dependencies)
    }

    /// Sorted, unique direct dependents. Unknown names yield no edges.
    pub fn reverse_dependencies(&self, name: &str) -> impl Iterator<Item = &str> {
        self.neighbors(name, |edges| &edges.dependents)
    }

    fn neighbors(
        &self,
        name: &str,
        select: impl FnOnce(&Edges) -> &[usize],
    ) -> impl Iterator<Item = &str> {
        self.unit(name)
            .map_or(&[][..], |unit| select(&unit.edges))
            .iter()
            .map(|&index| self.units[index].name.as_str())
    }

    pub(super) fn decode(reader: &mut dyn Read, max_bytes: usize) -> ArtifactResult<Self> {
        let mut json = Vec::new();
        reader
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut json)
            .map_err(|_| YoctoArtifactError::Invalid)?;
        if json.len() > max_bytes {
            return Err(YoctoArtifactError::Invalid);
        }
        let mut plan: YoctoPlanOutput =
            serde_json::from_slice(&json).map_err(|_| YoctoArtifactError::Invalid)?;
        drop(json);
        plan.units.sort_unstable_by(|a, b| a.unit.cmp(&b.unit));
        if plan
            .units
            .windows(2)
            .any(|pair| pair[0].unit == pair[1].unit)
        {
            return Err(YoctoArtifactError::Invalid);
        }

        let mut edges: Vec<Edges> = (0..plan.units.len()).map(|_| Edges::default()).collect();
        for index in 0..plan.units.len() {
            let mut dependencies = Vec::with_capacity(plan.units[index].dependencies.len());
            for name in std::mem::take(&mut plan.units[index].dependencies) {
                let dependency = plan
                    .units
                    .binary_search_by(|unit| unit.unit.cmp(&name))
                    .map_err(|_| YoctoArtifactError::Invalid)?;
                if dependency == index {
                    return Err(YoctoArtifactError::Invalid);
                }
                dependencies.push(dependency);
            }
            dependencies.sort_unstable();
            dependencies.dedup();
            for &dependency in &dependencies {
                edges[dependency].dependents.push(index);
            }
            edges[index].dependencies = dependencies;
        }
        validate_acyclic(&edges)?;

        Ok(Self {
            units: plan
                .units
                .into_iter()
                .zip(edges)
                .map(|(unit, edges)| PlanUnit {
                    name: unit.unit,
                    kind: unit.kind,
                    edges,
                })
                .collect(),
        })
    }

    pub(super) fn weight(&self) -> usize {
        size_of::<Self>()
            + self.units.capacity() * size_of::<PlanUnit>()
            + self
                .units
                .iter()
                .map(|unit| {
                    unit.name.as_str().len()
                        + (unit.edges.dependencies.capacity() + unit.edges.dependents.capacity())
                            * size_of::<usize>()
                })
                .sum::<usize>()
    }
}

fn validate_acyclic(edges: &[Edges]) -> ArtifactResult<()> {
    let mut remaining = Vec::with_capacity(edges.len());
    let mut ready = Vec::new();
    for (index, node) in edges.iter().enumerate() {
        remaining.push(node.dependencies.len());
        if node.dependencies.is_empty() {
            ready.push(index);
        }
    }
    let mut visited = 0;
    while let Some(index) = ready.pop() {
        visited += 1;
        for &dependent in &edges[index].dependents {
            remaining[dependent] -= 1;
            if remaining[dependent] == 0 {
                ready.push(dependent);
            }
        }
    }
    if visited != edges.len() {
        return Err(YoctoArtifactError::Invalid);
    }
    Ok(())
}
