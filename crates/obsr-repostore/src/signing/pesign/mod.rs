//! Strict, streaming archives for the pesign signing step.

mod newc;

pub(super) use self::newc::{Limits, Member, append, finish, inspect};
