//! Matches OBS build requirements against a worker's advertised capabilities.

mod constraints;
mod profile;
mod size;
#[cfg(test)]
mod tests;
#[cfg(kani)]
mod verification;

use std::collections::HashMap;

use obsr_db::build::{jobs::Candidate, workers::WorkerHello};
use obsr_model::{
    types::Arch,
    xml::{constraints::Constraints, from_str_strict},
};

use self::{constraints::matches, profile::WorkerProfile};

pub use self::profile::profile;

/// Evaluates candidates using one worker, architecture, and per-scan XML cache.
#[derive(Debug)]
pub struct Matcher<'worker> {
    worker: WorkerProfile<'worker>,
    arch: &'worker Arch,
    can_build: bool,
    secure_sandboxes: &'worker [String],
    parsed: HashMap<String, Option<Constraints>>,
}

impl<'worker> Matcher<'worker> {
    /// Starts an empty cache; construct this once per bounded claim scan.
    #[must_use]
    pub fn new(
        worker: &'worker WorkerHello,
        arch: &'worker Arch,
        secure_sandboxes: &'worker [String],
    ) -> Self {
        Self {
            worker: WorkerProfile::from(worker),
            arch,
            can_build: worker.build_arches.contains(arch),
            secure_sandboxes,
            parsed: HashMap::new(),
        }
    }

    /// Tests the requirements for this candidate's package and the selected architecture.
    ///
    /// Unreadable or unsupported constraint documents are ineligible rather than unrestricted.
    pub fn matches(&mut self, candidate: &Candidate) -> bool {
        if !self.can_build {
            return false;
        }
        let Some(xml) = candidate.constraints.as_deref() else {
            return true;
        };
        // Cache both successful and failed parses, without copying XML on cache hits.
        let accepts = |parsed: &Option<Constraints>| {
            parsed.as_ref().is_some_and(|rules| {
                matches(
                    rules,
                    &self.worker,
                    self.arch,
                    candidate.package_name.as_str(),
                    self.secure_sandboxes,
                )
            })
        };
        if let Some(parsed) = self.parsed.get(xml) {
            return accepts(parsed);
        }
        let parsed = from_str_strict::<Constraints>(xml).ok();
        let accepted = accepts(&parsed);
        self.parsed.insert(xml.to_owned(), parsed);
        accepted
    }
}
