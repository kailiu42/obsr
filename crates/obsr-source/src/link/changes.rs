//! Date-based merge behavior of OBS's `bs_mergechanges`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::str;

use time::{Date, Month, OffsetDateTime, Time, UtcOffset};

use super::patch::{TextOutput, check_text};

const SEPARATOR: &[u8] = b"-------------------------------------------------------------------";

#[derive(Clone, Copy)]
struct Entry<'a> {
    header: &'a [u8],
    text: &'a [u8],
}

impl<'a> Entry<'a> {
    fn text_key(self) -> Option<&'a [u8]> {
        // bs_mergechanges restores a missing trailing LF on every body line.
        (!self.text.is_empty()).then(|| without_lf(self.text))
    }

    fn write(self, output: &mut TextOutput) -> Result<(), String> {
        output.push(SEPARATOR)?;
        output.push(b"\n")?;
        output.push(self.header)?;
        output.push(b"\n")?;
        output.push(self.text)?;
        if !self.text.is_empty() && !self.text.ends_with(b"\n") {
            output.push(b"\n")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Entries<'a> {
    base: Vec<Entry<'a>>,
    theirs: Vec<Entry<'a>>,
    mine: Vec<Entry<'a>>,
}

/// Merges SUSE `.changes` records by UTC timestamp and the common ancestor.
pub(crate) fn merge(base: &[u8], mine: &[u8], theirs: &[u8]) -> Result<Vec<u8>, String> {
    let mut by_date: BTreeMap<i128, Entries<'_>> = BTreeMap::new();
    read_entries(base, |date, entry| {
        by_date.entry(date).or_default().base.push(entry)
    })?;
    read_entries(theirs, |date, entry| {
        by_date.entry(date).or_default().theirs.push(entry)
    })?;
    read_entries(mine, |date, entry| {
        by_date.entry(date).or_default().mine.push(entry)
    })?;

    let mut output = TextOutput::default();
    for entries in by_date.into_values().rev() {
        entries.write(&mut output)?;
    }
    Ok(output.finish())
}

impl Entries<'_> {
    fn write(self, output: &mut TextOutput) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        if self.base.is_empty() {
            if !(self.mine.is_empty() || self.theirs.is_empty()) {
                let mine: BTreeSet<_> = self.mine.iter().map(|entry| entry.text_key()).collect();
                let theirs: BTreeSet<_> =
                    self.theirs.iter().map(|entry| entry.text_key()).collect();
                if mine != theirs {
                    return Err(
                        "conflicting new .changes entries for the same timestamp".to_owned()
                    );
                }
            }
            for entry in self.theirs.into_iter().chain(self.mine) {
                if seen.insert(entry.text_key()) {
                    entry.write(output)?;
                }
            }
            return Ok(());
        }

        let mut matches: Vec<_> = (0..self.base.len()).map(|_| Matches::default()).collect();
        // Link.pm calls bs_mergechanges with the upstream side before the local side.
        for branch in self.theirs.into_iter().chain(self.mine) {
            let index = find_ancestor(branch, &self.base);
            matches[index].record(self.base[index], branch)?;
        }
        for (matched, base) in matches.into_iter().zip(self.base) {
            let entry = match (matched.count, matched.changed, matched.last) {
                (0..=1, None, _) => None, // Removed by at least one side.
                (2, Some(changed), _) => Some(changed),
                (2, None, last) => last,
                _ => return Err(conflict(base)),
            };
            if let Some(entry) = entry
                && seen.insert(entry.text_key())
            {
                entry.write(output)?;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Matches<'a> {
    count: usize,
    last: Option<Entry<'a>>,
    changed: Option<Entry<'a>>,
}

impl<'a> Matches<'a> {
    fn record(&mut self, base: Entry<'a>, branch: Entry<'a>) -> Result<(), String> {
        self.count += 1;
        if self.count > 2 {
            return Err(conflict(base));
        }
        if base.text_key() != branch.text_key() {
            if self
                .changed
                .is_some_and(|changed| changed.text_key() != branch.text_key())
            {
                return Err(conflict(base));
            }
            self.changed = Some(branch);
        }
        self.last = Some(branch);
        Ok(())
    }
}

fn conflict(base: Entry<'_>) -> String {
    format!(
        "conflicting .changes entries for {}",
        String::from_utf8_lossy(base.header)
    )
}

fn find_ancestor(branch: Entry<'_>, base: &[Entry<'_>]) -> usize {
    if base.len() == 1 {
        return 0;
    }
    if let Some(index) = base
        .iter()
        .position(|entry| entry.text_key() == branch.text_key())
    {
        return index;
    }
    // bs_mergechanges compares the sorted hash reference to 0.75, not its
    // similarity score. Thus the highest-ranked available ancestor always wins.
    let branch_words: HashSet<_> = tokens(branch.text).collect();
    let score = |ancestor: &Entry<'_>| {
        let (mut words, mut common) = (0u64, 0u64);
        for word in tokens(ancestor.text) {
            words += 1;
            common += u64::from(branch_words.contains(word));
        }
        if common == 0 { (0, 1) } else { (words, common) }
    };
    base.iter()
        .map(score)
        .enumerate()
        .max_by(|(_, (aw, ac)), (_, (bw, bc))| (aw * bc).cmp(&(bw * ac)))
        .map_or(0, |(index, _)| index)
}

fn tokens(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
}

fn without_lf(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

fn read_entries<'a>(input: &'a [u8], mut add: impl FnMut(i128, Entry<'a>)) -> Result<(), String> {
    check_text(input)?;
    let mut lines = input.split_inclusive(|&byte| byte == b'\n');
    let Some(start) = lines.next() else {
        return Ok(());
    };
    if without_lf(start) != SEPARATOR {
        return Err(".changes does not start with a separator".to_owned());
    }
    let mut offset = start.len();
    loop {
        let line = lines.next().ok_or(".changes separator without an entry")?;
        let header = without_lf(line);
        let split = header
            .windows(3)
            .position(|word| word == b" - ")
            .ok_or("missing .changes author")?;
        let author = &header[split + 3..];
        if author.is_empty() || author == b"0" {
            return Err("missing .changes author".to_owned());
        }
        let date = timestamp(&header[..split]).ok_or("invalid .changes timestamp")?;
        let utc = date
            .checked_to_offset(UtcOffset::UTC)
            .ok_or("invalid .changes timestamp")?;
        let stamp = utc.unix_timestamp_nanos();
        if stamp == 0 {
            return Err("invalid .changes timestamp".to_owned());
        }
        offset += line.len();
        let body_start = offset;
        // For historical entries with no minute or second, OBS treats the
        // remainder of the changelog as one body, including any separators.
        if utc.year() <= 2006 && utc.minute() == 0 && utc.second() == 0 {
            add(
                stamp,
                Entry {
                    header,
                    text: &input[body_start..],
                },
            );
            return Ok(());
        }
        let mut body_end = offset;
        let mut at_separator = false;
        for line in lines.by_ref() {
            offset += line.len();
            if without_lf(line) == SEPARATOR {
                at_separator = true;
                break;
            }
            body_end = offset;
        }
        add(
            stamp,
            Entry {
                header,
                text: &input[body_start..body_end],
            },
        );
        if !at_separator {
            return Ok(());
        }
    }
}

fn timestamp(date: &[u8]) -> Option<OffsetDateTime> {
    let mut parts = str::from_utf8(date).ok()?.split_ascii_whitespace();
    let mut first = parts.next()?;
    if weekday(first) {
        first = parts.next()?;
    }

    if first.contains('-') {
        let (date, embedded_clock) = first
            .split_once('T')
            .map_or((first, None), |(d, t)| (d, Some(t)));
        let mut fields = date.split('-');
        let year = fields.next()?.parse().ok()?;
        let month = Month::try_from(fields.next()?.parse::<u8>().ok()?).ok()?;
        let day = fields.next()?.parse().ok()?;
        if fields.next().is_some() {
            return None;
        }
        let clock = embedded_clock.or_else(|| parts.next());
        let offset = parts.next();
        if parts.next().is_some() {
            return None;
        }
        return datetime(year, month, day, clock, offset);
    }
    if let Some(month) = month(first) {
        // ctime, the normal SUSE spelling: Wed Aug  2 14:59:15 UTC 2017.
        let day = parts.next()?.parse().ok()?;
        let clock = parts.next()?;
        let next = parts.next()?;
        let (year, offset) = if let Ok(year) = next.parse() {
            (year, parts.next())
        } else {
            (parts.next()?.parse().ok()?, Some(next))
        };
        if parts.next().is_some() {
            return None;
        }
        return datetime(year, month, day, Some(clock), offset);
    }

    // An RFC-style date: Wed, 2 Aug 2017 14:59:15 +0000.
    let day = first.parse().ok()?;
    let month = month(parts.next()?)?;
    let mut year = parts.next()?.parse().ok()?;
    if (0..100).contains(&year) {
        year += if year < 50 { 2000 } else { 1900 };
    }
    let clock = parts.next();
    let offset = parts.next();
    if parts.next().is_some() {
        return None;
    }
    datetime(year, month, day, clock, offset)
}

fn weekday(word: &str) -> bool {
    [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ]
    .iter()
    .any(|name| name_matches(name, word.trim_end_matches(',')))
}

fn month(word: &str) -> Option<Month> {
    [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ]
    .iter()
    .position(|name| name_matches(name, word))
    .and_then(|index| Month::try_from(index as u8 + 1).ok())
}

fn name_matches(name: &str, word: &str) -> bool {
    name.eq_ignore_ascii_case(word) || name[..3].eq_ignore_ascii_case(word)
}

fn datetime(
    year: i32,
    month: Month,
    day: u8,
    clock: Option<&str>,
    offset: Option<&str>,
) -> Option<OffsetDateTime> {
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let (time, suffix) = match clock {
        Some(clock) => {
            let split = clock.find(['+', '-', 'Z']).unwrap_or(clock.len());
            let (hms, suffix) = clock.split_at(split);
            let mut parts = hms.split(':');
            let hour = parts.next()?.parse().ok()?;
            let minute = parts.next()?.parse().ok()?;
            let seconds = parts.next().unwrap_or("0");
            if parts.next().is_some() {
                return None;
            }
            let (seconds, nanos) = if let Some((whole, fraction)) = seconds.split_once('.') {
                if fraction.is_empty()
                    || fraction.len() > 9
                    || !fraction.as_bytes().iter().all(u8::is_ascii_digit)
                {
                    return None;
                }
                (
                    whole,
                    fraction.parse::<u32>().ok()? * 10u32.pow(9 - fraction.len() as u32),
                )
            } else {
                (seconds, 0)
            };
            (
                Time::from_hms_nano(hour, minute, seconds.parse().ok()?, nanos).ok()?,
                suffix,
            )
        }
        None => (Time::MIDNIGHT, ""),
    };
    let offset = match (suffix, offset) {
        ("", None) => UtcOffset::UTC,
        ("", Some(offset)) | (offset, None) => zone(offset)?,
        _ => return None,
    };
    Some(OffsetDateTime::new_in_offset(date, time, offset))
}

fn zone(zone: &str) -> Option<UtcOffset> {
    let minutes = match zone.as_bytes() {
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] | [sign @ (b'+' | b'-'), h1, h2, m1, m2] => {
            let pair = |a: &u8, b: &u8| {
                (a.is_ascii_digit() && b.is_ascii_digit())
                    .then(|| i32::from(a - b'0') * 10 + i32::from(b - b'0'))
            };
            let hour = pair(h1, h2)?;
            let minute = pair(m1, m2)?;
            if hour > 23 || minute > 59 {
                return None;
            }
            (hour * 60 + minute) * if *sign == b'+' { 1 } else { -1 }
        }
        plain => {
            let hours = match plain {
                b"UT" | b"UTC" | b"GMT" | b"Z" | b"WET" => 0,
                b"CET" | b"MET" | b"MEZ" | b"BST" | b"WEST" => 1,
                b"CEST" | b"MEST" | b"MESZ" | b"EET" => 2,
                b"EEST" | b"MSK" => 3,
                b"IST" => return UtcOffset::from_hms(5, 30, 0).ok(),
                b"JST" | b"KST" => 9,
                b"AEST" => 10,
                b"AEDT" => 11,
                b"NZST" => 12,
                b"NZDT" => 13,
                b"EDT" => -4,
                b"EST" | b"CDT" => -5,
                b"CST" | b"MDT" => -6,
                b"MST" | b"PDT" => -7,
                b"PST" => -8,
                _ => return None,
            };
            hours * 60
        }
    };
    UtcOffset::from_whole_seconds(minutes * 60).ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{SEPARATOR, merge};
    use crate::link::patch::property_config;

    fn entry(header: &str, body: &str) -> Vec<u8> {
        [SEPARATOR, b"\n", header.as_bytes(), b"\n", body.as_bytes()].concat()
    }

    proptest! {
        #![proptest_config(property_config())]
        #[test]
        fn disjoint_dates_merge_commutatively_and_are_sorted(
            a in "[a-z ]{1,24}", b in "[a-z ]{1,24}", c in "[a-z ]{1,24}",
        ) {
            let base = entry("Sat Jan  1 12:00:01 UTC 2022 - obs@example.org", &format!("- {a}\n"));
            let older = entry("Wed Jan  1 12:00:02 UTC 2020 - obs@example.org", &format!("- {b}\n"));
            let newer = entry("Sun Jan  1 12:00:03 UTC 2023 - obs@example.org", &format!("- {c}\n"));
            let left = [&older[..], &base].concat();
            let right = [&base[..], &newer].concat();
            let expected = [&newer[..], &base, &older].concat();
            prop_assert_eq!(merge(&base, &left, &right).map_err(TestCaseError::fail)?, expected.as_slice());
            prop_assert_eq!(merge(&base, &right, &left).map_err(TestCaseError::fail)?, expected);
        }
    }

    #[test]
    fn same_date_ancestor_matching_uses_whole_words() -> Result<(), String> {
        let when = "Wed Aug  2 14:59:15 UTC 2017 - obs@example.org";
        let first = entry(when, "cat\n");
        let second = entry(when, "dog\n");
        let edited = entry(when, "cat dogma\n");
        let base = [first.as_slice(), &second].concat();
        assert_eq!(merge(&base, &edited, &first)?, edited);
        Ok(())
    }

    #[test]
    fn normalizes_dates_and_resolves_a_one_sided_edit() -> Result<(), String> {
        let base = entry(
            "Wed Aug  2 14:59:15 UTC 2017 - obs@example.org",
            "- original\n",
        );
        let unchanged = entry(
            "Wed, 2 Aug 2017 16:59:15 +0200 - obs@example.org",
            "- original",
        );
        let edited = entry("2017-08-02T16:59:15+02:00 - obs@example.org", "- edited\n");
        assert_eq!(merge(&base, &edited, &unchanged)?, edited);
        assert!(merge(&base, &unchanged, b"")?.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_different_edits_and_different_new_entries_at_the_same_instant() {
        let when = "Wed Aug  2 14:59:15 UTC 2017 - obs@example.org";
        let base = entry(when, "- original\n");
        let a = entry(when, "- first edit\n");
        let b = entry(when, "- second edit\n");
        assert!(merge(&base, &a, &b).is_err());
        assert!(merge(b"", &a, &b).is_err());
    }

    #[test]
    fn treats_legacy_midnight_entries_as_one_body() -> Result<(), String> {
        let early = entry(
            "Tue Jan  3 02:00:00 CET 2006 - obs@example.org",
            "- first\n",
        );
        let later = entry(
            "Mon Jan  2 03:00:00 CET 2006 - obs@example.org",
            "- second\n",
        );
        let history = [early, later].concat();
        assert_eq!(merge(&history, &history, &history)?, history);
        Ok(())
    }
}
