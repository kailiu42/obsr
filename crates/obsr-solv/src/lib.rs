//! OBS dependency expansion, repository metadata and rebuild ordering.

mod depparse;
pub mod depsort;
pub mod expander;
pub mod meta;
mod order;
mod pool;
mod repo;

pub use order::{PackageOrder, orderpackids};
pub use pool::{DistType, PkgId, PkgRef, Pool, PreparedHashes, PrpNotReady, RepoId, RepoOrder};
pub use repo::{BinRef, BinaryInfo, SolvError};

pub(crate) use obsr_solv_sys::{DependencyId as DepId, Relation};
