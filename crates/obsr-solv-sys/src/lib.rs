//! Owns the native libsolv pool, its repository storage, and the FFI safety boundary.
//!
//! This is the only crate in the workspace allowed to use `unsafe`; see `README.md` for the
//! safety invariants. The borrow rules that keep native views valid are part of the API:
//!
//! Text borrowed from a pool blocks every mutation, because interning can move native
//! string storage:
//!
//! ```compile_fail
//! let mut pool = obsr_solv_sys::Pool::new();
//! let repo = pool.add_repo("repo").unwrap();
//! let name = pool.repo_name(repo).unwrap();
//! pool.intern("other").unwrap();
//! assert_eq!(name, "repo");
//! ```
//!
//! A package cannot outlive the pool that owns it:
//!
//! ```compile_fail
//! use obsr_solv_sys::{PackageId, Pool};
//!
//! fn use_after_drop(id: PackageId) {
//!     let package;
//!     {
//!         let pool = Pool::new();
//!         package = pool.package(id).unwrap();
//!     }
//!     assert_eq!(package.id(), id);
//! }
//! ```
//!
//! A borrowed package also prevents interning in its pool:
//!
//! ```compile_fail
//! use obsr_solv_sys::{PackageId, Pool};
//!
//! fn intern_while_borrowed(pool: &mut Pool, id: PackageId) {
//!     let package = pool.package(id).unwrap();
//!     pool.intern("other").unwrap();
//!     assert_eq!(package.id(), id);
//! }
//! ```
//!
//! A pool can move to another thread but cannot be shared, since lookups update native
//! caches:
//!
//! ```
//! fn assert_send<T: Send>() {}
//! assert_send::<obsr_solv_sys::Pool>();
//! ```
//!
//! ```compile_fail
//! fn assert_sync<T: Sync>() {}
//! assert_sync::<obsr_solv_sys::Pool>();
//! ```

mod package;
mod pool;
mod raw;
mod types;

#[allow(
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals
)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub use package::Package;
pub use pool::Pool;
pub use types::{
    Dependencies, DependencyId, DependencyKind, DependencyParts, DistType, Error, PackageId,
    PackageInput, REPO_COOKIE, Relation, RepoId, RepoMetadata,
};
