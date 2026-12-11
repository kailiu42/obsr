use obsr_db::source::revisions::TreeEntry;
use obsr_model::types::VRev;

pub(crate) struct CommitInfo<'a> {
    pub(crate) version: &'a str,
    pub(crate) release: Option<&'a str>,
}

pub(crate) trait CommitInfoProbe {
    fn probe(&self, entries: &[TreeEntry]) -> CommitInfo<'_>;
}

pub(crate) struct SourceCommitInfo;

impl CommitInfoProbe for SourceCommitInfo {
    fn probe(&self, entries: &[TreeEntry]) -> CommitInfo<'_> {
        CommitInfo {
            version: "unknown",
            release: entries
                .iter()
                .any(|entry| entry.name() == "_link")
                .then_some("0"),
        }
    }
}

/// Advances the newest matching version's counter; a known/unknown transition
/// cannot decrease the counter below the preceding revision's successor.
pub(crate) fn next_vrev(
    matching: Option<&VRev>,
    release: Option<&str>,
    previous_version_vrev: Option<&VRev>,
) -> VRev {
    let (prior_prefix, prior) = split(matching.map(VRev::as_str).unwrap_or_default());
    let (release_prefix, release) = split(release.unwrap_or_default());
    let previous = previous_version_vrev.map(|vrev| split(vrev.as_str()).1);
    let seed = previous.map_or(release, |prior| release.max(prior.saturating_add(1)));
    let prefix = if prior_prefix.is_empty() {
        release_prefix
    } else {
        prior_prefix
    };
    VRev::from(format!("{prefix}{}", seed.max(prior.saturating_add(1))))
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
            let local_suffix = current.as_ref().map_or(0, |vrev| split(vrev.as_str()).1);
            let target = override_vrev.or(target).map_or("0", VRev::as_str);
            let target = if target.is_empty() { "0" } else { target };
            let (prefix, number) = split(target);
            self.current = Some(if target.ends_with(|ch: char| ch.is_ascii_digit()) {
                VRev::from(format!("{prefix}{}", number.saturating_add(local_suffix)))
            } else {
                target.into()
            });
            self.previous = current;
        }
        if override_vrev.is_some() {
            self.previous.clone_from(&self.current);
            self.frozen = true;
        }
    }

    pub(crate) fn finish(self) -> Option<VRev> {
        self.current
    }
}

fn split(value: &str) -> (&str, u64) {
    let prefix = value.trim_end_matches(|ch: char| ch.is_ascii_digit());
    let number = value[prefix.len()..].parse().unwrap_or(0);
    (prefix, number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_counter_preserves_existing_prefix_and_floors_transitions() {
        let matching = VRev::from("2.3");
        let previous = VRev::from("9.11");
        assert_eq!(
            next_vrev(Some(&matching), Some("7.5"), None).as_str(),
            "2.5"
        );
        assert_eq!(
            next_vrev(Some(&matching), Some("7.5"), Some(&previous)).as_str(),
            "2.12"
        );
        assert_eq!(next_vrev(None, Some("7.5"), None).as_str(), "7.5");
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
