//! OBS dependency expansion, repository metadata and rebuild ordering.
//!
//! A [`PkgRef`] cannot outlive its [`Pool`]:
//!
//! ```compile_fail
//! use obsr_solv::{BinaryInfo, Pool};
//!
//! let package = {
//!     let mut pool = Pool::new();
//! #   let repo = pool.repo_from_data("demo", &[BinaryInfo {
//! #       name: "example".into(),
//! #       arch: "noarch".into(),
//! #       version: "1".into(),
//! #       ..BinaryInfo::default()
//! #   }]).expect("load demo repository");
//! #   let id = pool.packages(repo).next().expect("demo package");
//!     pool.pkg(id).expect("valid package ID")
//! };
//! println!("{}", package.name());
//! ```
//!
//! A live package borrow also prevents rebuilding the pool's provider index:
//!
//! ```compile_fail
//! use obsr_solv::{BinaryInfo, Pool, RepoOrder};
//!
//! let mut pool = Pool::new();
//! # let repo = pool.repo_from_data("demo", &[BinaryInfo {
//! #     name: "example".into(),
//! #     arch: "noarch".into(),
//! #     version: "1".into(),
//! #     ..BinaryInfo::default()
//! # }]).expect("load demo repository");
//! # let id = pool.packages(repo).next().expect("demo package");
//! let package = pool.pkg(id).expect("valid package ID");
//! pool.create_whatprovides(RepoOrder::Ordered).expect("index demo repository");
//! println!("{}", package.name());
//! ```

mod depparse;
pub mod depsort;
pub mod expander;
pub mod meta;
mod order;
mod pool;
mod repo;

pub use order::{PackageOrder, orderpackids};
pub use pool::{DistType, PkgId, PkgRef, Pool, PreparedHashes, PrpNotReady, RepoId, RepoOrder};
pub use repo::{BinRef, BinaryInfo, SolvError, validate_apk_v2_data};

pub(crate) use obsr_solv_sys::{DependencyId as DepId, Relation};
