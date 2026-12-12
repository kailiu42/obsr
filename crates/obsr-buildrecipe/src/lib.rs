//! Domain: `obsr-backend-core`.
//!
//! Owns `prjconf` and build recipe parsing, RPM macro expansion, and package
//! version comparison.
//!
//! RFC-0001 §§4, 7; OBSR-13, OBSR-14, and OBSR-15.

pub mod deps;
pub mod expand;
pub mod expr;
pub mod findfile;
pub mod macros;
mod perl;
pub mod preprocess;
pub mod prjconf;
pub mod recipe;
pub mod spec;
pub mod version;
