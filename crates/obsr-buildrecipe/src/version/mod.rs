//! Package version comparisons as used by obs-build's dependency expander.

mod apk;
mod deb;
mod rpm;
#[cfg(kani)]
mod verification;

use std::cmp::Ordering;

pub use apk::apk;
pub use deb::deb;
pub use rpm::rpm;

/// Whether missing RPM version or release components act as wildcards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionMode {
    /// Compare the entire epoch, version and release.
    Full,
    /// Omit a version or release comparison if either side leaves it unspecified.
    Dependency,
}

/// Compares dependency versions with the comparator obs-build selects for a binarytype.
///
/// `deb` and `apk` have their own comparisons; every other type, including
/// Arch Linux packages, uses the RPM dependency comparison as `Build.pm` does,
/// not pacman's `vercmp`.
#[must_use]
pub fn for_binarytype(binarytype: &[u8], left: &[u8], right: &[u8]) -> Ordering {
    match binarytype {
        b"deb" => deb(left, right),
        b"apk" => apk(left, right),
        _ => rpm(left, right, VersionMode::Dependency),
    }
}

fn evr(input: &[u8]) -> (&[u8], &[u8], &[u8]) {
    let (epoch, rest) = input
        .iter()
        .position(|&b| b == b':')
        .map(|index| (&input[..index], &input[index + 1..]))
        .filter(|(prefix, _)| !prefix.is_empty() && prefix.iter().all(u8::is_ascii_digit))
        .unwrap_or((b"0", input));
    let (version, release) = rest
        .iter()
        .rposition(|&b| b == b'-')
        .map_or((rest, b"".as_slice()), |index| {
            (&rest[..index], &rest[index + 1..])
        });
    (epoch, version, release)
}

fn take(input: &[u8], predicate: fn(&u8) -> bool) -> (&[u8], &[u8]) {
    input.split_at(
        input
            .iter()
            .position(|b| !predicate(b))
            .unwrap_or(input.len()),
    )
}

fn number(left: &[u8], right: &[u8]) -> Ordering {
    let (_, left) = take(left, |&b| b == b'0');
    let (_, right) = take(right, |&b| b == b'0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}
