use std::io::Read;

use bytes::Bytes;
use obsr_storage_client::cache::attribution::{DiffArchiveLimits, read_diff_archive};

use super::{ArtifactResult, YoctoArtifactError};

/// A native BitBake diff prefix and its size before truncation.
#[derive(Debug)]
pub struct SigDiff {
    pub bytes: Bytes,
    pub size: u64,
}

impl SigDiff {
    pub fn truncated(&self) -> bool {
        (self.bytes.len() as u64) < self.size
    }
}

/// Task diffs ordered by unit and task name. The bytes are not decoded as text.
#[derive(Debug)]
pub struct SigDiffs {
    units: Vec<UnitDiffs>,
}

#[derive(Debug)]
struct UnitDiffs {
    name: Box<str>,
    tasks: Vec<(Box<str>, SigDiff)>,
}

impl SigDiffs {
    /// Tasks that have a diff for this unit, without the `.diff` extension.
    pub fn tasks(&self, unit: &str) -> impl Iterator<Item = &str> {
        self.for_unit(unit).iter().map(|(name, _)| name.as_ref())
    }

    pub fn get(&self, unit: &str, task: &str) -> Option<&SigDiff> {
        let tasks = self.for_unit(unit);
        let index = tasks
            .binary_search_by(|(name, _)| name.as_ref().cmp(task))
            .ok()?;
        Some(&tasks[index].1)
    }

    fn for_unit(&self, unit: &str) -> &[(Box<str>, SigDiff)] {
        self.units
            .binary_search_by(|item| item.name.as_ref().cmp(unit))
            .ok()
            .map_or(&[], |index| &self.units[index].tasks)
    }

    pub(super) fn decode(
        reader: &mut dyn Read,
        limits: DiffArchiveLimits,
        preview: usize,
    ) -> ArtifactResult<Self> {
        let mut units: Vec<UnitDiffs> = Vec::new();
        read_diff_archive(reader, limits, |unit, task, size, reader| {
            let mut bytes = vec![0; size.min(preview as u64) as usize];
            reader.read_exact(&mut bytes)?;
            let diff = SigDiff {
                bytes: bytes.into(),
                size,
            };
            // The reader validates (unit, filename) order and rejects duplicates.
            // Stripping ".diff" preserves task order: '.' sorts before all task characters.
            if let Some(item) = units.last_mut().filter(|item| item.name.as_ref() == unit) {
                item.tasks.push((task.into(), diff));
            } else {
                units.push(UnitDiffs {
                    name: unit.into(),
                    tasks: vec![(task.into(), diff)],
                });
            }
            Ok(())
        })
        .map_err(|_| YoctoArtifactError::Invalid)?;
        Ok(Self { units })
    }

    pub(super) fn weight(&self) -> usize {
        size_of::<Self>()
            + self.units.capacity() * size_of::<UnitDiffs>()
            + self
                .units
                .iter()
                .map(|unit| {
                    unit.name.len()
                        + unit.tasks.capacity() * size_of::<(Box<str>, SigDiff)>()
                        + unit
                            .tasks
                            .iter()
                            .map(|(name, diff)| name.len() + diff.bytes.len())
                            .sum::<usize>()
                })
                .sum::<usize>()
    }
}
