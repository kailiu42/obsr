use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fmt,
    sync::LazyLock,
};

use bstr::BString;
use regex::bytes::Regex;

use crate::{
    macros::MacroTable,
    perl::{PerlNum, split_ws},
    preprocess::SpecWarningBudget,
    recipe::{RecipeInfo, RemoteAsset},
};

use super::{regex, split_first, truthy};

static SOURCE: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"(?i-u)^(Source|Patch)([0-9]*)[\x09-\x0d ]*",
        r"(?:[\x09-\x0d ]+[^:]*?)?:[\x09-\x0d ]*([^\x09-\x0d ]+)"
    ))
});
static GIT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?-u)^git(?:\+https?)?:.*?/([^/]+?)(?:#[^#]+)?$"));
static FILE_NAME: LazyLock<Regex> = LazyLock::new(|| regex(r"(?-u)([^/.][^/]+)$"));
static ARCHIVE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?-u)^(.+)\.tar\.(?:gz|xz|zst)$"));

#[derive(Default)]
pub(super) struct Assets {
    next_source: Number,
    next_patch: Number,
    remote: Option<RemoteAsset>,
    archive: Option<Archive>,
    move_assets: BTreeMap<BString, BString>,
    dir_assets: BTreeSet<BString>,
}

enum Archive {
    Automatic,
    Named(BString),
}

impl Assets {
    pub(super) fn begin_remote(&mut self, arg: &[u8]) {
        self.remote = Some(read_remote(arg).0);
    }

    pub(super) fn remote_url(&mut self, arg: &[u8], info: &mut RecipeInfo) {
        self.remote = None;
        let (remote, has_file_slot) = read_remote(arg);
        if let Some(dir) = remote.url.as_ref().and_then(|url| git_dir(url)) {
            self.dir_assets.insert(dir.into());
        }
        if has_file_slot || remote_present(&remote) {
            info.remote_assets.push(remote);
        }
    }

    pub(super) fn begin_archive(&mut self, arg: &[u8]) {
        self.archive = Some(if valid_dir(arg) && truthy(arg) {
            Archive::Named(arg.into())
        } else {
            Archive::Automatic
        });
    }

    pub(super) fn source(
        &mut self,
        line: &[u8],
        number: usize,
        info: &mut RecipeInfo,
        macros: &mut MacroTable,
        warnings: &mut SpecWarningBudget,
    ) -> bool {
        let Some(captures) = SOURCE.captures(line) else {
            return false;
        };
        let (_, [kind, explicit, value]) = captures.extract();
        let (tag, url_tag, next, entries) = if kind.eq_ignore_ascii_case(b"patch") {
            ("patch", "PATCHURL", &mut self.next_patch, &mut info.patches)
        } else {
            (
                "source",
                "SOURCEURL",
                &mut self.next_source,
                &mut info.sources,
            )
        };
        let index = if explicit.is_empty() {
            *next
        } else {
            Number::parse(explicit)
        };
        if index.at_least(*next) {
            *next = index.successor();
        }
        let key = BString::from(format!("{tag}{index}"));
        macros.set_body(format!("{url_tag}{index}").as_bytes(), value.into());
        match entries.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(value.into());
            }
            Entry::Occupied(mut entry) if entry.key().as_slice() == b"patch0" => {
                // Old RPM specs used separate unnumbered Patch and Patch0 tags.
                let previous = entry.insert(value.into());
                entries.insert(BString::from("patch"), previous);
            }
            Entry::Occupied(mut entry) => {
                entry.insert(value.into());
                info.diagnostics
                    .extend(warnings.render_parts(number, &[entry.key(), b" already exists"]));
            }
        }
        self.attach(value, info);
        true
    }

    fn attach(&mut self, value: &[u8], info: &mut RecipeInfo) {
        let archive = self.archive.take();
        if let Some(mut remote) = self.remote.take() {
            if remote.url.is_none() && has_scheme_marker(value) {
                remote.url = Some(value.into());
            }
            if let Some(url) = remote.url.as_ref()
                && let Some(file) = filename(value)
            {
                if let Some(dir) = git_dir(url) {
                    self.record(dir, file);
                    if file != dir {
                        remote.finalfile = Some(file.into());
                    }
                } else {
                    remote.file = Some(file.into());
                }
            }
            if remote_present(&remote) {
                info.remote_assets.push(remote);
            }
        } else if let Some(archive) = archive
            && let Some(file) = filename(value)
        {
            let dir = match &archive {
                Archive::Automatic => ARCHIVE
                    .captures(file)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_bytes())
                    .filter(|dir| truthy(dir)),
                Archive::Named(dir) => Some(dir.as_slice()),
            };
            if let Some(dir) = dir {
                self.record(dir, file);
            }
        }
    }

    fn record(&mut self, dir: &[u8], file: &[u8]) {
        self.dir_assets.insert(dir.into());
        if dir != file {
            self.move_assets.insert(dir.into(), file.into());
        }
    }

    pub(super) fn finish(self, info: &mut RecipeInfo) {
        info.dir_assets = self.dir_assets.into_iter().collect();
        info.move_assets = self
            .move_assets
            .into_iter()
            .map(|(mut dir, file)| {
                dir.push(b'/');
                dir.extend_from_slice(&file);
                dir
            })
            .collect();
    }
}

fn read_remote(arg: &[u8]) -> (RemoteAsset, bool) {
    let mut remote = RemoteAsset::default();
    let mut has_file_slot = false;
    for token in split_ws(arg) {
        if has_scheme_marker(token) {
            remote.url = Some(token.into());
        } else if split_first(token, b':').is_some_and(|(algorithm, _)| {
            !algorithm.is_empty()
                && algorithm
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        }) {
            remote.digest = Some(token.into());
        } else if token.len() > 1 && valid_dir(token) {
            // RemoteAssetUrl's filename regexp has no capture. It sets a present
            // but undefined field, which still causes the Perl hash to be emitted.
            has_file_slot = true;
        }
    }
    (remote, has_file_slot)
}

fn has_scheme_marker(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|pair| pair == b"//")
}

fn remote_present(remote: &RemoteAsset) -> bool {
    remote.url.is_some() || remote.digest.is_some()
}

fn valid_dir(dir: &[u8]) -> bool {
    dir.first().is_some_and(|b| *b != b'.') && !dir.contains(&b'/')
}

fn filename(value: &[u8]) -> Option<&[u8]> {
    Some(FILE_NAME.captures(value)?.get(1)?.as_bytes())
}

fn git_dir(url: &[u8]) -> Option<&[u8]> {
    let tail = GIT.captures(url)?.get(1)?.as_bytes();
    let dir = tail.split(|b| *b == b'?').next()?;
    Some(dir.strip_suffix(b".git").unwrap_or(dir))
}

/// Perl coerces oversized source and patch numbers to floating-point numbers.
#[derive(Clone, Copy)]
pub(super) enum Number {
    Exact(u64),
    Float(f64),
}

impl Default for Number {
    fn default() -> Self {
        Self::Exact(0)
    }
}

impl Number {
    fn parse(digits: &[u8]) -> Self {
        let text = std::str::from_utf8(digits).expect("source pattern captures ASCII digits");
        if let Ok(number) = text.parse() {
            Self::Exact(number)
        } else {
            Self::Float(
                text.parse()
                    .expect("ASCII decimal digits form a floating-point number"),
            )
        }
    }

    pub(super) fn at_least(self, other: Self) -> bool {
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => a >= b,
            (Self::Float(a), Self::Float(b)) => a >= b,
            (Self::Exact(a), Self::Float(b)) => a as f64 >= b,
            (Self::Float(a), Self::Exact(b)) => a >= b as f64,
        }
    }

    pub(super) fn successor(self) -> Self {
        match self {
            Self::Exact(number) => number
                .checked_add(1)
                .map_or(Self::Float(number as f64), Self::Exact),
            Self::Float(number) => Self::Float(number + 1.0),
        }
    }
}

impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Exact(number) => number.fmt(f),
            Self::Float(number) => PerlNum::Float(number).fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use bstr::BString;

    use super::Assets;
    use crate::recipe::RecipeInfo;

    #[test]
    fn automatic_archive_ignores_zero_directory() {
        let mut assets = Assets::default();
        let mut info = RecipeInfo::default();
        assets.begin_archive(b"");
        assets.attach(b"0.tar.gz", &mut info);
        assets.finish(&mut info);

        assert!(info.dir_assets.is_empty());
        assert!(info.move_assets.is_empty());
    }

    #[test]
    fn zero_archive_argument_falls_back_to_filename() {
        let mut assets = Assets::default();
        let mut info = RecipeInfo::default();
        assets.begin_archive(b"0");
        assets.attach(b"demo.tar.xz", &mut info);
        assets.finish(&mut info);

        assert_eq!(info.dir_assets, [BString::from("demo")]);
        assert_eq!(info.move_assets, [BString::from("demo/demo.tar.xz")]);
    }
}
