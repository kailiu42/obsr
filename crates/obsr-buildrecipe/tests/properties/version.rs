//! Version comparison orders.

use std::cmp::Ordering;

use obsr_buildrecipe::version::{VersionMode, apk, deb, rpm};
use proptest::prelude::*;

use crate::strategies::version::{
    apk_extension, apk_version, related_versions, render_rpm, rpm_evr,
};

type Compare = fn(&[u8], &[u8]) -> Ordering;

fn rpm_full(a: &[u8], b: &[u8]) -> Ordering {
    rpm(a, b, VersionMode::Full)
}

fn rpm_dependency(a: &[u8], b: &[u8]) -> Ordering {
    rpm(a, b, VersionMode::Dependency)
}

/// Checks reflexivity, antisymmetry and transitivity over all triples.
fn assert_total_order(cmp: Compare, versions: &[Vec<u8>]) -> Result<(), TestCaseError> {
    for a in versions {
        prop_assert_eq!(
            cmp(a, a),
            Ordering::Equal,
            "reflexive: {:?}",
            bstr::BStr::new(a)
        );
        for b in versions {
            let ab = cmp(a, b);
            prop_assert_eq!(ab, cmp(b, a).reverse(), "antisymmetric");
            for c in versions {
                if ab.is_le() && cmp(b, c).is_le() {
                    prop_assert!(
                        cmp(a, c).is_le(),
                        "transitive: {:?} <= {:?} <= {:?}",
                        bstr::BStr::new(a),
                        bstr::BStr::new(b),
                        bstr::BStr::new(c)
                    );
                }
            }
        }
    }
    Ok(())
}

proptest! {
    /// V1: RPM `Full` and Debian comparisons are total orders on any bytes.
    #[test]
    fn rpm_full_and_deb_are_total_orders(versions in related_versions(6)) {
        assert_total_order(rpm_full, &versions)?;
        assert_total_order(deb, &versions)?;
    }

    /// V2: apk is a total order on versions without a leading `~` whose
    /// numbers fit in a `u64`.
    #[test]
    fn apk_is_a_total_order(versions in prop::collection::vec(apk_version(), 3..6)) {
        let versions: Vec<Vec<u8>> = versions.into_iter().map(String::into_bytes).collect();
        assert_total_order(apk, &versions)?;
    }

    /// V2: a leading `~` matches any version that extends it at a token boundary.
    #[test]
    fn apk_fuzzy_prefix_matches_extensions(
        base in apk_version(),
        extensions in prop::collection::vec(apk_extension(), 1..3),
    ) {
        let extended = format!("{base}{}", extensions.concat());
        let fuzzy = format!("~{base}");
        prop_assert_eq!(apk(fuzzy.as_bytes(), extended.as_bytes()), Ordering::Equal);
        prop_assert_eq!(apk(extended.as_bytes(), fuzzy.as_bytes()), Ordering::Equal);
    }

    /// V3: `Dependency` mode is antisymmetric, treats a missing version or
    /// release as a wildcard, and otherwise agrees with `Full`.
    #[test]
    fn rpm_dependency_mode_wildcards(left in rpm_evr(), right in rpm_evr()) {
        let (a, b) = (render_rpm(&left), render_rpm(&right));
        let (a, b) = (a.as_bytes(), b.as_bytes());
        let order = rpm_dependency(a, b);
        prop_assert_eq!(order, rpm_dependency(b, a).reverse());
        if order != Ordering::Equal {
            prop_assert_eq!(order, rpm_full(a, b));
        }
        let epoch = |evr: &(Option<String>, String, Option<String>)| {
            evr.0.as_deref().map_or(0, |e| e.parse::<u32>().unwrap_or(0))
        };
        if epoch(&left) == epoch(&right) && left.1 == right.1
            && (left.2.is_none() || right.2.is_none())
        {
            prop_assert_eq!(order, Ordering::Equal);
        }
        // An epoch-only capability has an empty version.
        if epoch(&left) == epoch(&right) {
            let bare = format!("{}:", epoch(&right));
            prop_assert_eq!(rpm_dependency(a, bare.as_bytes()), Ordering::Equal);
        }
    }

    /// V4: leading zeros do not change an RPM or Debian number, and a `~`
    /// suffix sorts before the version it extends.
    #[test]
    fn anchored_version_orders(
        head in "[a-z]{0,2}",
        digits in "[1-9][0-9]{0,4}",
        zeros in 1_usize..4,
        suffix in "[a-z0-9]{1,3}",
    ) {
        let plain = format!("{head}{digits}");
        let padded = format!("{head}{}{digits}", "0".repeat(zeros));
        prop_assert_eq!(rpm_full(plain.as_bytes(), padded.as_bytes()), Ordering::Equal);
        prop_assert_eq!(deb(plain.as_bytes(), padded.as_bytes()), Ordering::Equal);
        let tilde = format!("{plain}~{suffix}");
        prop_assert_eq!(rpm_full(tilde.as_bytes(), plain.as_bytes()), Ordering::Less);
        prop_assert_eq!(deb(tilde.as_bytes(), plain.as_bytes()), Ordering::Less);
        let next = format!("{}", digits.parse::<u32>().unwrap_or(0) + 1);
        let bumped = format!("{head}{next}");
        prop_assert_eq!(rpm_full(plain.as_bytes(), bumped.as_bytes()), Ordering::Less);
        prop_assert_eq!(deb(plain.as_bytes(), bumped.as_bytes()), Ordering::Less);
    }

    /// V4: apk letters and numbers order as bytes and integers.
    #[test]
    fn anchored_apk_orders(
        number in 0_u64..1_000_000,
        other in 0_u64..1_000_000,
        letter in b'a'..=b'z',
        later in b'a'..=b'z',
    ) {
        let (a, b) = (format!("1.{number}"), format!("1.{other}"));
        prop_assert_eq!(apk(a.as_bytes(), b.as_bytes()), number.cmp(&other));
        let (a, b) = (format!("1{}", char::from(letter)), format!("1{}", char::from(later)));
        prop_assert_eq!(apk(a.as_bytes(), b.as_bytes()), letter.cmp(&later));
    }
}
