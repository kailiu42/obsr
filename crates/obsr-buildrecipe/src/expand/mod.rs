//! Expand package requirements and assemble build environments.

mod buildenv;
mod intrepo;
mod repo;
mod request;
mod rich;
mod solver;
#[cfg(kani)]
mod verification;

pub use buildenv::{BuildEnv, VmInstallExpansion};
pub use intrepo::IntrepoOptions;
pub use repo::{MemQuery, MemRepo, RepoPackage, RepoQuery};
pub use request::{ConflictKind, ExpandFlags, ExpandRequest, JobConflict};
pub use solver::{BuildExpander, DepExpander, ExpandError, ExpandResult, Expansion};

fn trim_start(bytes: &[u8]) -> &[u8] {
    bytes
        .split_at(
            bytes
                .iter()
                .position(|&b| !crate::perl::is_space(b))
                .unwrap_or(bytes.len()),
        )
        .1
}

fn trim_end(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes
        .iter()
        .rposition(|&b| !crate::perl::is_space(b))
        .map_or(0, |end| end + 1)]
}

fn trim(bytes: &[u8]) -> &[u8] {
    trim_end(trim_start(bytes))
}
