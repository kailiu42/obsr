use std::cmp::Ordering;

use obsr_model::types::VRev;

/// Advances the newest matching version's counter or keeps a greater release seed.
///
/// Pass the preceding revision's vrev and its expanded vrev only on a transition
/// between a known and an unknown version. The new counter must exceed both.
/// Decimal suffixes are exact even beyond Perl's integer precision.
pub(crate) fn next_vrev(
    matching: Option<&VRev>,
    release: Option<&str>,
    previous_version_vrev: Option<&VRev>,
    expanded: Option<&str>,
) -> VRev {
    let (matching_prefix, matching) = split_decimal(matching.map_or("", VRev::as_str));
    let (release_prefix, release) = split_decimal(release.unwrap_or_default());
    let prefix = if matching_prefix.is_empty() {
        release_prefix
    } else {
        matching_prefix
    };
    let previous = split_decimal(previous_version_vrev.map_or("", VRev::as_str)).1;
    let expanded = split_decimal(expanded.unwrap_or_default()).1;
    let transition = std::cmp::max_by(previous, expanded, |a, b| cmp_decimal(a, b));
    let transition_wins = cmp_decimal(transition, matching).is_gt();
    let floor = if transition_wins {
        transition
    } else {
        matching
    };

    let mut result = add_decimal(prefix, floor, "1");
    // OBS raises the seed on a transition before comparing it with the
    // matching successor. Only a seed beating that successor keeps padding.
    let order = cmp_decimal(release, &result[prefix.len()..]);
    if order.is_gt() || (order.is_eq() && transition_wins && release.starts_with('0')) {
        result.truncate(prefix.len());
        result.push_str(release);
    }
    VRev::from(result)
}

/// Compares ASCII decimal digits numerically, treating empty strings as zero.
pub(crate) fn cmp_decimal(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn split_decimal(value: &str) -> (&str, &str) {
    let prefix = value.trim_end_matches(|ch: char| ch.is_ascii_digit());
    value.split_at(prefix.len())
}

fn add_decimal(prefix: &str, left: &str, right: &str) -> String {
    let mut left = left.trim_start_matches('0').bytes().rev();
    let mut right = right.trim_start_matches('0').bytes().rev();
    let mut result = Vec::with_capacity(prefix.len() + left.len().max(right.len()) + 1);
    result.extend_from_slice(prefix.as_bytes());
    let mut carry = 0;
    loop {
        let sum =
            carry + (left.next().unwrap_or(b'0') - b'0') + (right.next().unwrap_or(b'0') - b'0');
        result.push(b'0' + sum % 10);
        carry = sum / 10;
        if carry == 0 && left.len() == 0 && right.len() == 0 {
            break;
        }
    }
    result[prefix.len()..].reverse();
    String::from_utf8(result).expect("UTF-8 prefix and ASCII digits")
}

pub(crate) struct LinkVRev {
    current: Option<VRev>,
    previous: Option<VRev>,
    frozen: bool,
}

impl LinkVRev {
    pub(crate) fn new(local: Option<&VRev>) -> Self {
        Self {
            current: local.cloned(),
            previous: Some(VRev::from("0")),
            frozen: false,
        }
    }

    pub(crate) fn push(
        &mut self,
        target: Option<&VRev>,
        override_vrev: Option<&VRev>,
        cicount: Option<&str>,
    ) {
        if cicount == Some("copy") {
            self.current = self.previous.take();
        }
        if cicount == Some("local") {
            self.frozen = true;
        }
        if self.frozen {
            self.previous.clone_from(&self.current);
        } else {
            let current = self.current.take();
            let local_suffix = current
                .as_ref()
                .map_or("", |vrev| split_decimal(vrev.as_str()).1);
            let target = override_vrev.or(target).map_or("0", VRev::as_str);
            let target = if target.is_empty() { "0" } else { target };
            let (prefix, number) = split_decimal(target);
            self.current = Some(if !number.is_empty() {
                VRev::from(add_decimal(prefix, number, local_suffix))
            } else {
                target.into()
            });
            self.previous = current;
        }
        if override_vrev.is_some() {
            self.freeze();
        }
    }

    pub(crate) fn freeze(&mut self) {
        // A later cicount="copy" must also see the frozen value.
        self.previous.clone_from(&self.current);
        self.frozen = true;
    }

    pub(crate) fn finish(self) -> Option<VRev> {
        self.current
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::*;

    #[test]
    fn revision_counter_preserves_existing_prefix_and_floors_transitions() {
        let matching = VRev::from("2.3");
        let previous = VRev::from("9.11");
        assert_eq!(
            next_vrev(Some(&matching), Some("7.5"), None, None).as_str(),
            "2.5"
        );
        assert_eq!(
            next_vrev(Some(&matching), Some("7.5"), Some(&previous), None).as_str(),
            "2.12"
        );
        assert_eq!(next_vrev(None, Some("7.5"), None, None).as_str(), "7.5");
    }

    #[test]
    fn revision_counter_keeps_padding_only_when_release_strictly_wins() {
        assert_eq!(next_vrev(None, Some("05"), None, None).as_str(), "05");
        assert_eq!(next_vrev(None, Some("01"), None, None).as_str(), "1");
        assert_eq!(
            next_vrev(Some(&VRev::from("2.4")), Some("7.05"), None, None).as_str(),
            "2.5"
        );
        assert_eq!(
            next_vrev(Some(&VRev::from("2.3")), Some("7.05"), None, None).as_str(),
            "2.05"
        );
        assert_eq!(
            next_vrev(None, Some("7.05"), Some(&VRev::from("9.4")), None).as_str(),
            "7.05"
        );
    }

    #[test]
    fn revision_counter_uses_greater_head_or_expanded_suffix_for_transition() {
        let matching = VRev::from("2.3");
        let previous = VRev::from("9.11");
        assert_eq!(
            next_vrev(Some(&matching), Some("7.5"), Some(&previous), Some("1.20")).as_str(),
            "2.21"
        );
        assert_eq!(
            next_vrev(Some(&matching), Some("7.5"), Some(&previous), Some("1.9")).as_str(),
            "2.12"
        );
        assert_eq!(next_vrev(None, None, None, Some("1.9")).as_str(), "10");
    }

    #[test]
    fn revision_counter_compares_and_carries_arbitrary_width_decimals() {
        let matching = VRev::from("2.9999999999999999999999999999999999999999");
        assert_eq!(
            next_vrev(
                Some(&matching),
                Some("010000000000000000000000000000000000000000"),
                None,
                None,
            )
            .as_str(),
            "2.10000000000000000000000000000000000000000"
        );
        assert_eq!(
            next_vrev(
                Some(&matching),
                Some("010000000000000000000000000000000000000001"),
                None,
                None,
            )
            .as_str(),
            "2.010000000000000000000000000000000000000001"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            rng_seed: RngSeed::Fixed(66),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn revision_counter_is_the_smallest_value_above_matching_and_transition(
            matching in any::<u64>(),
            release in any::<u64>(),
            previous in any::<u64>(),
            expanded in any::<u64>(),
        ) {
            let result = next_vrev(
                Some(&VRev::from(format!("2.{matching}"))),
                Some(&format!("7.{release}")),
                Some(&VRev::from(format!("9.{previous}"))),
                Some(&format!("4.{expanded}")),
            );
            let suffix = result.as_str().strip_prefix("2.").expect("matching prefix");
            let number: u128 = suffix.parse().expect("decimal vrev suffix");
            let counter_floor = u128::from(matching.max(previous).max(expanded)) + 1;
            prop_assert_eq!(number, counter_floor.max(u128::from(release)));
        }
    }

    #[test]
    fn expanded_floor_retains_large_target_counters() {
        let mut counter = LinkVRev::new(Some(&VRev::from("1.12")));
        counter.push(Some(&VRev::from("2.99999999999999999999")), None, None);
        assert_eq!(
            counter.finish(),
            Some(VRev::from("2.100000000000000000011"))
        );
    }

    #[test]
    fn frozen_counter_ignores_deeper_targets_and_copy() {
        let mut counter = LinkVRev::new(Some(&VRev::from("3")));
        counter.push(Some(&VRev::from("4")), None, None);
        counter.freeze();
        counter.push(Some(&VRev::from("9")), None, Some("copy"));
        assert_eq!(counter.finish(), Some(VRev::from("7")));
    }

    #[test]
    fn link_counter_copy_uses_previous_hop_and_explicit_version_freezes_chain() {
        let mut vrev = LinkVRev::new(Some(&VRev::from("7")));
        vrev.push(Some(&VRev::from("10")), None, None);
        vrev.push(
            Some(&VRev::from("4")),
            Some(&VRev::from("2.1")),
            Some("copy"),
        );
        vrev.push(Some(&VRev::from("90")), None, None);
        assert_eq!(vrev.finish(), Some(VRev::from("2.8")));
    }
}
