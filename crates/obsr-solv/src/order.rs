/// Whether the OBS package order gives precedence to maintenance incidents or package names.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum PackageOrder {
    /// Compare base package and flavor before incident number.
    #[default]
    Standard,
    /// Compare newest incident first across packages.
    MaintenanceRelease,
}

/// Sorts build package IDs in the order used to resolve competing OBS binaries.
///
/// Within a package/flavor, an unversioned package precedes its incident variants,
/// and imported variants sort as old incidents. `_volatile` always comes last.
#[must_use]
pub fn orderpackids<'a>(
    order: PackageOrder,
    packages: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    let mut keys: Vec<_> = packages.into_iter().map(PackageKey::new).collect();
    keys.sort_unstable_by(|left, right| {
        let name = || (left.base, left.flavor).cmp(&(right.base, right.flavor));
        let incident = || right.incident.cmp(&left.incident);
        left.volatile
            .cmp(&right.volatile)
            .then_with(|| match order {
                PackageOrder::Standard => name().then_with(incident),
                PackageOrder::MaintenanceRelease => incident().then_with(name),
            })
            .then_with(|| left.original.cmp(right.original))
    });
    keys.into_iter().map(|key| key.original).collect()
}

struct PackageKey<'a> {
    original: &'a str,
    base: &'a str,
    flavor: &'a str,
    incident: i64,
    volatile: bool,
}

impl<'a> PackageKey<'a> {
    fn new(original: &'a str) -> Self {
        // Generated product and patchinfo IDs use a colon that isn't a flavor separator.
        let (package, flavor) = match original.rsplit_once(':') {
            Some((base, flavor))
                if !matches!(base, "_product" | "_patchinfo") && !flavor.is_empty() =>
            {
                (base, flavor)
            }
            _ => (original, ""),
        };

        const UNVERSIONED: i64 = 99_999_999_999_999;
        let (base, incident) = if let Some((base, incident)) = package
            .rsplit_once('.')
            .filter(|(_, number)| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        {
            (base, incident_number(incident))
        } else {
            imported_incident(package).unwrap_or((package, UNVERSIONED))
        };

        Self {
            original,
            base,
            flavor,
            incident,
            volatile: original == "_volatile",
        }
    }
}

fn incident_number(digits: &str) -> i64 {
    digits.parse().unwrap_or(i64::MAX)
}

fn imported_incident(package: &str) -> Option<(&str, i64)> {
    const IMPORTED_OFFSET: i64 = 1_000_000;
    let (base, imported) = package.rsplit_once(".imported_")?;
    let prefix = imported.trim_end_matches(|c: char| c.is_ascii_digit());
    let digits = &imported[prefix.len()..];
    (!digits.is_empty()).then(|| (base, incident_number(digits) - IMPORTED_OFFSET))
}

#[cfg(test)]
mod tests {
    use super::{PackageOrder, orderpackids};

    #[test]
    fn maintenance_release_compares_incidents_before_package_names() {
        let candidates = ["a.9", "_volatile", "a.imported_OLD13", "b.11", "a.10", "b"];
        assert_eq!(
            orderpackids(PackageOrder::Standard, candidates),
            ["a.10", "a.9", "a.imported_OLD13", "b", "b.11", "_volatile"]
        );
        assert_eq!(
            orderpackids(PackageOrder::MaintenanceRelease, candidates),
            ["b", "b.11", "a.10", "a.9", "a.imported_OLD13", "_volatile"]
        );
    }

    #[test]
    fn groups_flavors_and_preserves_generated_package_ids() {
        assert_eq!(
            orderpackids(
                PackageOrder::Standard,
                [
                    "pkg.1:f",
                    "pkg.5",
                    "_product:a.2",
                    "pkg:f",
                    "_product:a.9",
                    "pkg"
                ]
            ),
            [
                "_product:a.9",
                "_product:a.2",
                "pkg",
                "pkg.5",
                "pkg:f",
                "pkg.1:f"
            ]
        );
    }
}
