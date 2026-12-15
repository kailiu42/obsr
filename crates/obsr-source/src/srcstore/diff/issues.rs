use std::collections::BTreeSet;
use std::sync::LazyLock;

use obsr_storage_client::server::response::ApiError;
use regex::Regex;

use super::{Blobs, DiffSide, State, charge, limit_error};

const MAX_CHANGELOG_ENTRIES: usize = 16_384;
const MAX_ISSUES: usize = 8_192;
const MAX_ISSUE_ID_BYTES: usize = 64;

static RECORD_SEPARATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-{42,}").expect("the changelog separator expression is valid"));
static REFERENCES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:(?<cve>CVE-[0-9]{4}-[0-9]+)|",
        r"(?<bnc>bnc|BNC|bsc|BSC)[ \t]*[#:][ \t]*(?<bug>[0-9]+)|",
        r"(?<tracker>boost|bco|RT|deb|beo|fdo|GCC|bgo|bio|Kernel|K|bko|kde|blp|lp|Meego|bmo|ITS|i|",
        r"fate|Fate|FATE|rh|bso|sf|Xamarin|bxo|svg)[ \t]*#[ \t]*(?<id>[0-9]+))\b"
    ))
    .expect("the issue reference expression is valid")
});

pub(super) struct Issue {
    pub(super) state: State,
    pub(super) tracker: &'static str,
    pub(super) name: String,
    pub(super) label: String,
    pub(super) url: String,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Reference<'a> {
    tracker: &'static str,
    id: &'a str,
}

impl Reference<'_> {
    fn into_issue(self, state: State) -> Issue {
        let (label, show_url) = match self.tracker {
            "cve" => (self.id.to_owned(), "https://www.cve.org/CVERecord?id="),
            tracker => (
                format!("{tracker}#{}", self.id),
                match tracker {
                    "boost" => "https://svn.boost.org/trac/boost/ticket/",
                    "bco" => "http://bugzilla.clutter-project.org/show_bug.cgi?id=",
                    "RT" => "http://rt.cpan.org/Public/Bug/Display.html?id=",
                    "deb" => "http://bugs.debian.org/cgi-bin/bugreport.cgi?bug=",
                    "beo" => "https://bugs.eclipse.org/bugs/show_bug.cgi?id=",
                    "fdo" => "https://bugs.freedesktop.org/show_bug.cgi?id=",
                    "GCC" => "http://gcc.gnu.org/bugzilla/show_bug.cgi?id=",
                    "bgo" => "https://bugzilla.gnome.org/show_bug.cgi?id=",
                    "bio" => "https://bugzilla.icculus.org/show_bug.cgi?id=",
                    "bko" => "https://bugzilla.kernel.org/show_bug.cgi?id=",
                    "kde" => "https://bugs.kde.org/show_bug.cgi?id=",
                    "lp" => "https://bugs.launchpad.net/bugs/",
                    "Meego" => "https://bugs.meego.com/show_bug.cgi?id=",
                    "bmo" => "https://bugzilla.mozilla.org/show_bug.cgi?id=",
                    "bnc" => "https://bugzilla.novell.com/show_bug.cgi?id=",
                    "bsc" => "https://bugzilla.suse.com/show_bug.cgi?id=",
                    "ITS" => "http://www.openldap.org/its/index.cgi/Contrib?id=",
                    "i" => "http://openoffice.org/bugzilla/show_bug.cgi?id=",
                    "fate" => "https://features.opensuse.org/",
                    "rh" => "https://bugzilla.redhat.com/show_bug.cgi?id=",
                    "bso" => "https://bugzilla.samba.org/show_bug.cgi?id=",
                    "sf" => "http://sf.net/support/tracker.php?aid=",
                    "Xamarin" => "http://bugzilla.xamarin.com/show_bug.cgi?id=",
                    "bxo" => "https://bugzilla.xfce.org/show_bug.cgi?id=",
                    "svg" => "https://savannah.gnu.org/bugs/?",
                    _ => unreachable!("issue references are assigned a known tracker"),
                },
            ),
        };
        Issue {
            state,
            tracker: self.tracker,
            name: self.id.to_owned(),
            label,
            url: format!("{show_url}{}", self.id),
        }
    }
}

pub(super) fn compare(blobs: &Blobs) -> Result<Vec<Issue>, ApiError> {
    let mut old = BTreeSet::new();
    let mut new = BTreeSet::new();
    let mut remaining = MAX_CHANGELOG_ENTRIES;
    for (side, target) in [(DiffSide::Old, &mut old), (DiffSide::New, &mut new)] {
        for (file, data) in blobs.map(side) {
            if !file.ends_with(".changes") {
                continue;
            }
            let Ok(changelog) = std::str::from_utf8(data) else {
                continue;
            };
            for record in RECORD_SEPARATOR.split(changelog) {
                charge(&mut remaining, 1, "too many changelog entries")?;
                target.insert(record);
            }
        }
    }
    let removed = references(old.difference(&new).copied())?;
    let added = references(new.difference(&old).copied())?;
    if removed.is_empty() && added.is_empty() {
        return Ok(Vec::new());
    }
    let kept = references(old.intersection(&new).copied())?;
    let mut issues = Vec::new();
    for reference in removed.union(&added).copied() {
        let state = if kept.contains(&reference)
            || (removed.contains(&reference) && added.contains(&reference))
        {
            State::Changed
        } else if added.contains(&reference) {
            State::Added
        } else {
            State::Deleted
        };
        issues.push(reference.into_issue(state));
    }
    issues.sort_unstable_by(|a, b| (a.state, &a.label).cmp(&(b.state, &b.label)));
    Ok(issues)
}

fn references<'a>(
    records: impl Iterator<Item = &'a str>,
) -> Result<BTreeSet<Reference<'a>>, ApiError> {
    let mut found = BTreeSet::new();
    for record in records {
        for matched in REFERENCES.captures_iter(record) {
            let (tracker, id) = if let Some(cve) = matched.name("cve") {
                ("cve", cve.as_str())
            } else if let Some(bug) = matched.name("bug") {
                let tracker = if matches!(&matched["bnc"], "bsc" | "BSC") {
                    "bsc"
                } else {
                    "bnc"
                };
                (tracker, bug.as_str())
            } else {
                let tracker = match &matched["tracker"] {
                    "boost" => "boost",
                    "bco" => "bco",
                    "RT" => "RT",
                    "deb" => "deb",
                    "beo" => "beo",
                    "fdo" => "fdo",
                    "GCC" => "GCC",
                    "bgo" => "bgo",
                    "bio" => "bio",
                    "Kernel" | "K" | "bko" => "bko",
                    "kde" => "kde",
                    "lp" | "blp" => "lp",
                    "Meego" => "Meego",
                    "bmo" => "bmo",
                    "ITS" => "ITS",
                    "i" => "i",
                    "fate" | "Fate" | "FATE" => "fate",
                    "rh" => "rh",
                    "bso" => "bso",
                    "sf" => "sf",
                    "Xamarin" => "Xamarin",
                    "bxo" => "bxo",
                    "svg" => "svg",
                    _ => unreachable!("the issue expression matches a fixed tracker vocabulary"),
                };
                (
                    tracker,
                    matched
                        .name("id")
                        .expect("the tracker branch captures an ID")
                        .as_str(),
                )
            };
            if id.len() <= MAX_ISSUE_ID_BYTES {
                found.insert(Reference { tracker, id });
            }
            if found.len() > MAX_ISSUES {
                return Err(limit_error("too many changelog issue references"));
            }
        }
    }
    Ok(found)
}
