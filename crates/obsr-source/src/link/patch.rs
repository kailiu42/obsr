use std::collections::BTreeMap;
use std::iter::Peekable;
use std::ops::Range;
use std::str;

use obsr_model::types::FileName;

pub(crate) const MAX_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_LINES: usize = 2_000_000;
const LIMIT_ERROR: &str = "text exceeds 64 MiB or 2000000 lines";
const BAD_HUNK: &str = "malformed patch hunk";
const SEARCH_LIMIT: &str = "patch search budget exhausted";

// One deterministic allowance per expanded tree (the unit cached by xsrcmd5).
// Charge both lines and bytes so repeated near-matches on long lines are bounded too.
#[derive(Clone, Copy)]
pub(crate) struct SearchBudget {
    lines: usize,
    bytes: usize,
}

impl Default for SearchBudget {
    fn default() -> Self {
        Self {
            lines: 8 * MAX_LINES,
            bytes: 8 * MAX_BYTES,
        }
    }
}
const NO_NEWLINE: &[u8] = b"\\ No newline at end of file";

pub(crate) fn check_text(input: &[u8]) -> Result<(), String> {
    if input.len() > MAX_BYTES || line_slices(input).take(MAX_LINES + 1).count() > MAX_LINES {
        return Err(LIMIT_ERROR.to_owned());
    }
    Ok(())
}

fn line_slices(input: &[u8]) -> impl Iterator<Item = &[u8]> {
    input.split_inclusive(|&byte| byte == b'\n')
}

pub(super) fn text_lines(input: &[u8]) -> Result<Vec<&[u8]>, String> {
    if input.len() > MAX_BYTES {
        return Err(LIMIT_ERROR.to_owned());
    }
    let lines: Vec<_> = line_slices(input).take(MAX_LINES + 1).collect();
    if lines.len() > MAX_LINES {
        return Err(LIMIT_ERROR.to_owned());
    }
    Ok(lines)
}

#[derive(Default)]
pub(super) struct TextOutput {
    bytes: Vec<u8>,
    newlines: usize,
}

impl TextOutput {
    pub(super) fn push(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.bytes.len() + bytes.len() > MAX_BYTES {
            return Err(LIMIT_ERROR.to_owned());
        }
        self.append(bytes, bytes.iter().filter(|&&byte| byte == b'\n').count())
    }

    pub(super) fn line(&mut self, line: &[u8]) -> Result<(), String> {
        if !self.bytes.is_empty() && !self.bytes.ends_with(b"\n") {
            return Err("unterminated line before end of file".to_owned());
        }
        if self.bytes.len() + line.len() > MAX_BYTES {
            return Err(LIMIT_ERROR.to_owned());
        }
        self.append(line, usize::from(line.ends_with(b"\n")))
    }

    fn append(&mut self, bytes: &[u8], newlines: usize) -> Result<(), String> {
        if let Some(&last) = bytes.last() {
            self.newlines += newlines;
            if self.newlines + usize::from(last != b'\n') > MAX_LINES {
                return Err(LIMIT_ERROR.to_owned());
            }
            self.bytes.extend_from_slice(bytes);
        }
        Ok(())
    }

    pub(super) fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// A parsed source patch. Hunk ranges refer to the input without copying line contents.
pub(crate) struct Patch<T> {
    input: T,
    files: Vec<FileDiff>,
}

#[cfg(test)]
pub(crate) fn apply(files: &mut BTreeMap<String, Vec<u8>>, patch: &[u8]) -> Result<(), String> {
    Patch::parse(patch)?.apply(files)
}

impl<T: AsRef<[u8]>> Patch<T> {
    pub(crate) fn parse(input: T) -> Result<Self, String> {
        let bytes = input.as_ref();
        check_text(bytes)?;
        let mut lines = Lines {
            input: bytes,
            offset: 0,
        }
        .peekable();
        let mut files = Vec::new();
        let mut git = None;
        while let Some(line) = lines.next() {
            let text = header_text(line.bytes);
            if let Some(paths) = text.strip_prefix(b"diff --git ") {
                finish_git(git.take(), &mut files)?;
                git = Some(GitHeader {
                    paths,
                    action: None,
                    mode: false,
                });
            } else if let Some(old) = text.strip_prefix(b"--- ") {
                let new = take_prefix(&mut lines, b"+++ ")?;
                files.push(parse_file(
                    bytes,
                    old,
                    new,
                    git.take(),
                    &mut lines,
                    Format::Unified,
                )?);
            } else if let Some(old) = text.strip_prefix(b"*** ") {
                let new = take_prefix(&mut lines, b"--- ")?;
                files.push(parse_file(
                    bytes,
                    old,
                    new,
                    git.take(),
                    &mut lines,
                    Format::Context,
                )?);
            } else if text.starts_with(b"@@")
                || text.starts_with(b"***************")
                || text == b"GIT binary patch"
                || text.starts_with(b"Binary files ")
            {
                return Err("unexpected or unsupported patch data".to_owned());
            } else if let Some(git) = git.as_mut() {
                git.read_line(text)?;
            }
        }
        finish_git(git, &mut files)?;
        if files.is_empty() {
            return Err("no file diffs in patch".to_owned());
        }
        Ok(Self { input, files })
    }

    pub(crate) fn file_count(&self) -> usize {
        self.files.len()
    }

    pub(crate) fn file_names(&self, index: usize) -> impl Iterator<Item = &str> {
        self.files[index].candidates().map(FileName::as_str)
    }

    pub(crate) fn apply_file(
        &self,
        index: usize,
        files: &mut BTreeMap<String, Vec<u8>>,
        budget: &mut SearchBudget,
    ) -> Result<(), String> {
        let lookup = |name: &str| files.get(name).map(Vec::as_slice);
        if let Some(FileUpdate { name, contents }) =
            self.files[index].apply(self.input.as_ref(), lookup, budget)?
        {
            if let Some(contents) = contents {
                files.insert(name.to_owned(), contents);
            } else {
                files.remove(name);
            }
        }
        Ok(())
    }

    /// Applies all file diffs, leaving the original files intact on any error.
    #[cfg(test)]
    fn apply(self, files: &mut BTreeMap<String, Vec<u8>>) -> Result<(), String> {
        let mut pending: BTreeMap<&str, Option<Vec<u8>>> = BTreeMap::new();
        let mut budget = SearchBudget::default();
        for diff in &self.files {
            let lookup = |name: &str| match pending.get(name) {
                Some(contents) => contents.as_deref(),
                None => files.get(name).map(Vec::as_slice),
            };
            if let Some(FileUpdate { name, contents }) =
                diff.apply(self.input.as_ref(), lookup, &mut budget)?
            {
                pending.insert(name, contents);
            }
        }
        for (name, contents) in pending {
            if let Some(contents) = contents {
                files.insert(name.to_owned(), contents);
            } else {
                files.remove(name);
            }
        }
        Ok(())
    }
}

struct FileDiff {
    old: Option<FileName>,
    new: Option<FileName>,
    action: Action,
    hunks: Vec<Hunk>,
}

struct FileUpdate<'a> {
    name: &'a str,
    contents: Option<Vec<u8>>,
}

impl FileDiff {
    /// GNU patch(1)'s best name rule without `-p`: after stripping directories
    /// all names have one component and their full length is their basename
    /// length. Prefer fewer bytes, keeping the old name first on ties.
    fn candidates(&self) -> impl Iterator<Item = &FileName> {
        let old = self.old.as_ref().filter(|_| self.action != Action::Create);
        let new = self.new.as_ref().filter(|&name| Some(name) != old);
        let names = match (old, new) {
            (Some(a), Some(b)) if b.as_str().len() < a.as_str().len() => [new, old],
            _ => [old, new],
        };
        names.into_iter().flatten()
    }

    fn appears_to_create(&self) -> bool {
        self.hunks.first().is_some_and(|hunk| {
            hunk.start == 0 && hunk.rows.iter().all(|row| row.kind == Kind::Add)
        })
    }

    fn apply<'src>(
        &self,
        patch: &[u8],
        lookup: impl Fn(&str) -> Option<&'src [u8]>,
        budget: &mut SearchBudget,
    ) -> Result<Option<FileUpdate<'_>>, String> {
        let (name, source) = if self.action == Action::Create {
            let name = self
                .new
                .as_ref()
                .ok_or("patch has no name for new file")?
                .as_str();
            if lookup(name).is_some() {
                return Err(format!("patch would overwrite existing file {name}"));
            }
            (name, &[][..])
        } else if let Some(existing) = self
            .candidates()
            .map(FileName::as_str)
            .find_map(|name| lookup(name).map(|source| (name, source)))
        {
            existing
        } else if self.action == Action::Modify && self.appears_to_create() {
            let name = self
                .candidates()
                .next()
                .ok_or("patch has no name for new file")?;
            (name.as_str(), &[][..])
        } else {
            return Err("patch target file does not exist".to_owned());
        };
        if self.action == Action::Modify && self.hunks.is_empty() {
            check_text(source)?;
            return Ok(None);
        }
        let result = apply_file(source, patch, &self.hunks, budget)
            .map_err(|error| format!("{name}: {error}"))?;
        let contents = if self.action == Action::Delete {
            if !result.is_empty() {
                return Err(format!("patch did not remove all content from {name}"));
            }
            None
        } else {
            Some(result)
        };
        Ok(Some(FileUpdate { name, contents }))
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Action {
    Modify,
    Create,
    Delete,
}

#[derive(Copy, Clone)]
enum Format {
    Unified,
    Context,
}

struct GitHeader<'a> {
    paths: &'a [u8],
    action: Option<Action>,
    mode: bool,
}

impl GitHeader<'_> {
    fn read_line(&mut self, line: &[u8]) -> Result<(), String> {
        let (action, mode) = if let Some(mode) = line.strip_prefix(b"new file mode ") {
            (Some(Action::Create), mode)
        } else if let Some(mode) = line.strip_prefix(b"deleted file mode ") {
            (Some(Action::Delete), mode)
        } else if let Some(mode) = line
            .strip_prefix(b"old mode ")
            .or_else(|| line.strip_prefix(b"new mode "))
        {
            (None, mode)
        } else if let Some(index) = line.strip_prefix(b"index ") {
            if let Some(mode) = index.split(|&byte| byte == b' ').nth(1) {
                check_mode(mode)?;
            }
            return Ok(());
        } else {
            if [b"rename ".as_slice(), b"copy "]
                .iter()
                .any(|tag| line.starts_with(tag))
            {
                return Err("patch renames and copies are unsupported".to_owned());
            }
            return Ok(());
        };
        check_mode(mode)?;
        self.mode = true;
        if let Some(action) = action
            && self.action.replace(action).is_some()
        {
            return Err("conflicting patch file modes".to_owned());
        }
        Ok(())
    }
}

fn check_mode(mode: &[u8]) -> Result<(), String> {
    if mode.len() != 6
        || !mode.starts_with(b"100")
        || !mode[3..].iter().all(|byte| matches!(byte, b'0'..=b'7'))
    {
        return Err("patch targets a non-regular file".to_owned());
    }
    Ok(())
}

fn finish_git(git: Option<GitHeader<'_>>, files: &mut Vec<FileDiff>) -> Result<(), String> {
    if let Some(git) = git {
        if !git.mode {
            return Err("git file diff has no hunks or mode change".to_owned());
        }
        let (old, new) = git_paths(git.paths)?;
        files.push(file_diff(old, new, git.action, Vec::new())?);
    }
    Ok(())
}

fn git_paths(paths: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let space = if paths.starts_with(b"\"") {
        quoted_end(paths)?
    } else {
        let mid = paths.len() / 2;
        // With --git headers, Git leaves spaces unquoted. Prefer the split
        // yielding the same path on both sides for mode-only changes.
        if paths.get(mid) == Some(&b' ')
            && paths[..mid]
                .strip_prefix(b"a/")
                .is_some_and(|old| paths[mid + 1..].strip_prefix(b"b/") == Some(old))
        {
            mid
        } else {
            paths
                .windows(3)
                .position(|token| token == b" b/" || token == b" \"b")
                .ok_or("malformed git patch paths")?
        }
    };
    let (old, new) = paths.split_at(space);
    Ok((
        old,
        new.strip_prefix(b" ").ok_or("malformed git patch paths")?,
    ))
}

fn parse_file<'a>(
    bytes: &[u8],
    old: &'a [u8],
    new: &'a [u8],
    git: Option<GitHeader<'a>>,
    lines: &mut Peekable<Lines<'a>>,
    format: Format,
) -> Result<FileDiff, String> {
    let mut hunks = Vec::new();
    while let Some(line) = lines.peek() {
        let text = header_text(line.bytes);
        let hunk = match format {
            Format::Unified if text.starts_with(b"@@ ") => unified_hunk(text, lines)?,
            Format::Context if text.starts_with(b"***************") => {
                lines.next();
                context_hunk(bytes, lines)?
            }
            _ => break,
        };
        hunks.push(hunk);
    }
    if hunks.is_empty() {
        return Err("file diff has no hunks".to_owned());
    }
    file_diff(old, new, git.and_then(|header| header.action), hunks)
}

fn file_diff(
    old: &[u8],
    new: &[u8],
    action: Option<Action>,
    hunks: Vec<Hunk>,
) -> Result<FileDiff, String> {
    let old = file_name(old)?;
    let new = file_name(new)?;
    let action = match (&old, &new, action) {
        (None, None, _) | (None, _, Some(Action::Delete)) | (_, None, Some(Action::Create)) => {
            return Err("invalid /dev/null file diff".to_owned());
        }
        (None, _, _) | (_, _, Some(Action::Create)) => Action::Create,
        (_, None, _) | (_, _, Some(Action::Delete)) => Action::Delete,
        _ => Action::Modify,
    };
    Ok(FileDiff {
        old,
        new,
        action,
        hunks,
    })
}

fn file_name(header: &[u8]) -> Result<Option<FileName>, String> {
    let path = if header.starts_with(b"\"") {
        let end = quoted_end(header)?;
        if !header[end..].is_empty() && !header[end].is_ascii_whitespace() {
            return Err("malformed quoted patch path".to_owned());
        }
        std::borrow::Cow::Owned(decode_path(&header[1..end - 1])?)
    } else {
        std::borrow::Cow::Borrowed(
            header
                .iter()
                .position(|&byte| byte == b'\t')
                .map(|tab| &header[..tab])
                .or_else(|| strip_posix_timestamp(header))
                .unwrap_or(header),
        )
    };
    if path.as_ref() == b"/dev/null" {
        return Ok(None);
    }
    let basename = path.rsplit(|&byte| byte == b'/').next().unwrap_or(&path);
    let basename = str::from_utf8(basename).map_err(|_| "patch filename is not UTF-8")?;
    if basename == "_link" {
        return Err("cannot create or change a link from a patch".to_owned());
    }
    FileName::try_from(basename)
        .map(Some)
        .map_err(|error| error.to_string())
}

fn strip_posix_timestamp(header: &[u8]) -> Option<&[u8]> {
    // Traditional context diff uses a space followed by a ctime timestamp,
    // unlike GNU's tab-separated ISO timestamps. The filename may contain spaces too.
    let mut path = header;
    let mut last_word = || {
        path = path.trim_ascii_end();
        let space = path.iter().rposition(|&byte| byte == b' ')?;
        let word = &path[space + 1..];
        path = &path[..space];
        Some(word)
    };
    let (year, clock, day, month, weekday) = (
        last_word()?,
        last_word()?,
        last_word()?,
        last_word()?,
        last_word()?,
    );
    if !(year.len() == 4
        && year.iter().all(u8::is_ascii_digit)
        && matches!(clock, [a, b, b':', c, d, b':', e, f] if [a,b,c,d,e,f].into_iter().all(u8::is_ascii_digit))
        && day.len() <= 2
        && day.iter().all(u8::is_ascii_digit)
        && matches!(
            month,
            b"Jan"
                | b"Feb"
                | b"Mar"
                | b"Apr"
                | b"May"
                | b"Jun"
                | b"Jul"
                | b"Aug"
                | b"Sep"
                | b"Oct"
                | b"Nov"
                | b"Dec"
        )
        && matches!(
            weekday,
            b"Mon" | b"Tue" | b"Wed" | b"Thu" | b"Fri" | b"Sat" | b"Sun"
        ))
    {
        return None;
    }
    Some(path)
}

fn quoted_end(path: &[u8]) -> Result<usize, String> {
    let mut escaped = false;
    for (i, &byte) in path.iter().enumerate().skip(1) {
        if byte == b'"' && !escaped {
            return Ok(i + 1);
        }
        escaped = byte == b'\\' && !escaped;
    }
    Err("unterminated quoted patch path".to_owned())
}

fn decode_path(mut path: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoded = Vec::with_capacity(path.len());
    while let Some((&byte, rest)) = path.split_first() {
        path = rest;
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let (&escaped, rest) = path.split_first().ok_or("invalid patch path escape")?;
        path = rest;
        decoded.push(match escaped {
            b'\\' | b'"' => escaped,
            b'a' => 7,
            b'b' => 8,
            b't' => b'\t',
            b'n' => b'\n',
            b'v' => 11,
            b'f' => 12,
            b'r' => b'\r',
            b'0'..=b'3' => {
                let [a @ b'0'..=b'7', b @ b'0'..=b'7', rest @ ..] = rest else {
                    return Err("invalid octal patch path escape".to_owned());
                };
                path = rest;
                (escaped - b'0') * 64 + (a - b'0') * 8 + (b - b'0')
            }
            _ => return Err("invalid patch path escape".to_owned()),
        });
    }
    Ok(decoded)
}

#[derive(Clone, Copy)]
struct Line<'a> {
    bytes: &'a [u8],
    offset: usize,
}

struct Lines<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for Lines<'a> {
    type Item = Line<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = line_slices(&self.input[self.offset..]).next()?;
        let line = Line {
            bytes,
            offset: self.offset,
        };
        self.offset += bytes.len();
        Some(line)
    }
}

fn header_text(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn take_prefix<'a>(lines: &mut Peekable<Lines<'a>>, prefix: &[u8]) -> Result<&'a [u8], String> {
    lines
        .next()
        .and_then(|line| header_text(line.bytes).strip_prefix(prefix))
        .ok_or_else(|| "malformed patch header".to_owned())
}

struct Hunk {
    start: usize,
    rows: Vec<Row>,
}

struct Row {
    kind: Kind,
    bytes: Range<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Context,
    Remove,
    Add,
}

impl Row {
    fn parse(
        line: Line<'_>,
        kind: Kind,
        prefix_len: usize,
        lines: &mut Peekable<Lines<'_>>,
    ) -> Self {
        let mut payload = line.bytes.len();
        if lines
            .next_if(|marker| header_text(marker.bytes) == NO_NEWLINE)
            .is_some()
            && line.bytes.ends_with(b"\n")
        {
            payload -= 1;
        }
        Self {
            kind,
            bytes: line.offset + prefix_len..line.offset + payload,
        }
    }
}

fn unified_hunk(header: &[u8], lines: &mut Peekable<Lines<'_>>) -> Result<Hunk, String> {
    let mut fields = header.split(|&byte| byte == b' ');
    fields.next();
    let before = fields
        .next()
        .and_then(|value| value.strip_prefix(b"-"))
        .ok_or(BAD_HUNK)?;
    let after = fields
        .next()
        .and_then(|value| value.strip_prefix(b"+"))
        .ok_or(BAD_HUNK)?;
    if fields.next() != Some(b"@@") {
        return Err(BAD_HUNK.to_owned());
    }
    let (start, mut old) = unified_range(before)?;
    let (_, mut new) = unified_range(after)?;
    lines.next(); // The caller inspected, but did not consume, the header.
    let mut rows = Vec::new();
    while old != 0 || new != 0 {
        let line = lines.next().ok_or(BAD_HUNK)?;
        let (kind, prefix) = match line.bytes.first() {
            Some(b' ') => (Kind::Context, 1),
            Some(b'-') => (Kind::Remove, 1),
            Some(b'+') => (Kind::Add, 1),
            Some(b'\n') => (Kind::Context, 0),
            _ => return Err(BAD_HUNK.to_owned()),
        };
        if kind != Kind::Add {
            old = old.checked_sub(1).ok_or(BAD_HUNK)?;
        }
        if kind != Kind::Remove {
            new = new.checked_sub(1).ok_or(BAD_HUNK)?;
        }
        rows.push(Row::parse(line, kind, prefix, lines));
    }
    if !rows.iter().any(|row| row.kind != Kind::Context) {
        return Err(BAD_HUNK.to_owned());
    }
    Ok(Hunk { start, rows })
}

fn number(bytes: &[u8]) -> Result<usize, String> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(BAD_HUNK.to_owned());
    }
    bytes.iter().try_fold(0, |value, &digit| {
        let value = value * 10 + usize::from(digit - b'0');
        if value <= MAX_LINES {
            Ok(value)
        } else {
            Err("patch hunk range exceeds line limit".to_owned())
        }
    })
}

fn unified_range(range: &[u8]) -> Result<(usize, usize), String> {
    let mut parts = range.splitn(2, |&byte| byte == b',');
    let start = number(parts.next().ok_or(BAD_HUNK)?)?;
    let count = parts.next().map_or(Ok(1), number)?;
    let start = if count == 0 {
        start
    } else {
        start.checked_sub(1).ok_or(BAD_HUNK)?
    };
    Ok((start, count))
}

fn context_range(range: &[u8], suffix: &[u8]) -> Result<(usize, usize, bool), String> {
    let range = range.strip_suffix(suffix).ok_or(BAD_HUNK)?.trim_ascii_end();
    let mut parts = range.splitn(2, |&byte| byte == b',');
    let start = number(parts.next().ok_or(BAD_HUNK)?)?;
    let end = parts.next().map(number).transpose()?;
    let single = end.is_none();
    let end = end.unwrap_or(start);
    match (start, end) {
        (0, 0) => Ok((0, 0, single)),
        (start, end) if start != 0 && end >= start => Ok((start - 1, end - start + 1, single)),
        _ => Err(BAD_HUNK.to_owned()),
    }
}

fn context_hunk(bytes: &[u8], lines: &mut Peekable<Lines<'_>>) -> Result<Hunk, String> {
    let (mut start, old_count, old_single) = context_range(take_prefix(lines, b"*** ")?, b"****")?;
    let old = context_rows(lines, old_count, b'-', Kind::Remove);
    let (_, new_count, new_single) = context_range(take_prefix(lines, b"--- ")?, b"----")?;
    let new = context_rows(lines, new_count, b'+', Kind::Add);
    if !((old.is_empty() || old.len() == old_count) && (new.is_empty() || new.len() == new_count)) {
        return Err(BAD_HUNK.to_owned());
    }
    // Context diff omits a side containing only unchanged lines.
    let old_context = old.iter().filter(|row| row.kind == Kind::Context).count();
    let new_context = new.iter().filter(|row| row.kind == Kind::Context).count();
    let rows = match (old.is_empty(), new.is_empty()) {
        (true, false) if new_context == old_count => new,
        (true, false) if old_single && new_context == 0 => {
            // In context diff a singleton number is ambiguous. If no old or
            // context lines were provided, it denotes the line before the insertion.
            start += 1;
            new
        }
        (false, true) if old_context == new_count => old,
        (false, true) if new_single && old_context == 0 => old,
        (false, false) if old_context == new_context => {
            let mut rows = Vec::new();
            let mut old = old.into_iter().peekable();
            let mut new = new.into_iter().peekable();
            loop {
                while let Some(row) = old.next_if(|row| row.kind != Kind::Context) {
                    rows.push(row);
                }
                while let Some(row) = new.next_if(|row| row.kind != Kind::Context) {
                    rows.push(row);
                }
                match (old.next(), new.next()) {
                    (Some(a), Some(b)) if bytes[a.bytes.clone()] == bytes[b.bytes.clone()] => {
                        rows.push(a)
                    }
                    (None, None) => break,
                    _ => return Err(BAD_HUNK.to_owned()),
                }
            }
            rows
        }
        _ => return Err(BAD_HUNK.to_owned()),
    };
    if !rows.iter().any(|row| row.kind != Kind::Context) {
        return Err(BAD_HUNK.to_owned());
    }
    Ok(Hunk { start, rows })
}

fn context_rows(
    lines: &mut Peekable<Lines<'_>>,
    count: usize,
    changed: u8,
    change: Kind,
) -> Vec<Row> {
    let mut rows = Vec::new();
    while rows.len() < count {
        let Some(line) = lines.next_if(|line| {
            matches!(line.bytes, [kind, b' ', ..] if matches!(kind, b' ' | b'!') || *kind == changed)
        }) else {
            break;
        };
        let kind = if line.bytes[0] == b' ' {
            Kind::Context
        } else {
            change
        };
        rows.push(Row::parse(line, kind, 2, lines));
    }
    rows
}

fn apply_file(
    input: &[u8],
    patch: &[u8],
    hunks: &[Hunk],
    budget: &mut SearchBudget,
) -> Result<Vec<u8>, String> {
    let lines = text_lines(input)?;
    let mut old = Vec::new();
    let mut output = TextOutput::default();
    let mut cursor = 0;
    let mut offset = 0;
    for hunk in hunks {
        let prefix = hunk
            .rows
            .iter()
            .take_while(|row| row.kind == Kind::Context)
            .count();
        let suffix = hunk
            .rows
            .iter()
            .rev()
            .take_while(|row| row.kind == Kind::Context)
            .count();
        let mut matched = None;
        for fuzz in 0..=2 {
            let head = fuzz.min(prefix);
            let tail = fuzz.min(suffix);
            if fuzz > 0 && head == (fuzz - 1).min(prefix) && tail == (fuzz - 1).min(suffix) {
                break;
            }
            let rows = &hunk.rows[head..hunk.rows.len() - tail];
            let expected = (hunk.start + head) as isize + offset;
            old.clear();
            old.extend(
                rows.iter()
                    .filter(|row| row.kind != Kind::Add)
                    .map(|row| &patch[row.bytes.clone()]),
            );
            if let Some(near) = locate(&lines[cursor..], &old, expected - cursor as isize, budget)?
            {
                let start = cursor + near;
                offset = start as isize - (hunk.start + head) as isize;
                matched = Some((start, rows));
                break;
            }
        }
        let (start, rows) =
            matched.ok_or_else(|| format!("hunk at line {} did not apply", hunk.start + 1))?;
        for line in &lines[cursor..start] {
            output.line(line)?;
        }
        cursor = start;
        for row in rows {
            match row.kind {
                Kind::Context => {
                    output.line(lines[cursor])?;
                    cursor += 1;
                }
                Kind::Remove => cursor += 1,
                Kind::Add => output.line(&patch[row.bytes.clone()])?,
            }
        }
    }
    for line in &lines[cursor..] {
        output.line(line)?;
    }
    Ok(output.finish())
}

fn locate(
    text: &[&[u8]],
    old: &[&[u8]],
    expected: isize,
    budget: &mut SearchBudget,
) -> Result<Option<usize>, &'static str> {
    let Some(last) = text.len().checked_sub(old.len()) else {
        return Ok(None);
    };
    let expected = expected.clamp(0, last as isize) as usize;
    // Prefer the forward match on ties. Never scan the opposite end of the
    // file when a small offset suffices.
    for distance in 0..=expected.max(last - expected) {
        let right = (distance <= last - expected).then_some(expected + distance);
        let left = expected.checked_sub(distance).filter(|_| distance != 0);
        'candidate: for start in [right, left].into_iter().flatten() {
            for (actual, wanted) in text[start..].iter().zip(old) {
                budget.lines = budget.lines.checked_sub(1).ok_or(SEARCH_LIMIT)?;
                if actual.len() != wanted.len() {
                    continue 'candidate;
                }
                budget.bytes = budget.bytes.checked_sub(actual.len()).ok_or(SEARCH_LIMIT)?;
                if actual != wanted {
                    continue 'candidate;
                }
            }
            return Ok(Some(start));
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(super) fn property_config() -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x17),
        failure_persistence: None,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use similar::TextDiff;

    use super::{MAX_LINES, Patch, SEARCH_LIMIT, SearchBudget, apply, locate, property_config};

    #[test]
    fn selects_gnu_best_name() -> Result<(), String> {
        const BOTH: &[&str] = &["x.spec.orig", "x.spec"];
        const OLD: &[&str] = &["x.spec.orig"];
        const HEADER: &str = "--- x.spec.orig\n+++ x.spec\n";
        const CHANGE: &str = "@@ -1 +1 @@\n-old\n+new\n";
        const ADD: &str = "@@ -0,0 +1 @@\n+new\n";
        const CONTEXT: &str = "*** x.spec.orig\n--- x.spec\n***************\n";
        let changed = Some(("x.spec", "new\n"));
        for (names, header, hunk, update) in [
            (BOTH, HEADER, CHANGE, changed),
            (BOTH, "--- a/x.spec.orig\n+++ b/x.spec\n", CHANGE, changed),
            (
                BOTH,
                "--- pkg.orig/x.spec.orig\n+++ pkg/x.spec\n",
                CHANGE,
                changed,
            ),
            (
                &["x.spec", "x.spec.new"],
                "--- x.spec\n+++ x.spec.new\n",
                CHANGE,
                changed,
            ),
            (
                &["ab", "cd"],
                "--- ab\n+++ cd\n",
                CHANGE,
                Some(("ab", "new\n")),
            ),
            (
                &["abc", "éa"],
                "--- abc\n+++ éa\n",
                CHANGE,
                Some(("abc", "new\n")),
            ),
            (
                &["yy", "x"],
                "--- yy\n+++ d/x\n",
                CHANGE,
                Some(("x", "new\n")),
            ),
            (OLD, HEADER, CHANGE, Some(("x.spec.orig", "new\n"))),
            (
                BOTH,
                CONTEXT,
                "*** 1 ****\n! old\n--- 1 ----\n! new\n",
                changed,
            ),
            (
                BOTH,
                "diff --git a/x.spec.orig b/x.spec\n--- a/x.spec.orig\n+++ b/x.spec\n",
                CHANGE,
                changed,
            ),
            (
                &["x.spec.orig", "x.spec", "zz"],
                "Index: zz\n--- x.spec.orig\n+++ x.spec\n",
                CHANGE,
                changed,
            ),
            (&[], HEADER, ADD, changed),
            (&[], CONTEXT, "*** 0 ****\n--- 1 ----\n+ new\n", changed),
            (&[], HEADER, "@@ -1,0 +2 @@\n+new\n", None),
            (&[], HEADER, CHANGE, None),
            (OLD, HEADER, ADD, Some(("x.spec.orig", "new\nold\n"))),
            (
                BOTH,
                "--- x.spec.orig\n+++ /dev/null\n",
                "@@ -1 +0,0 @@\n-old\n",
                Some(("x.spec.orig", "")),
            ),
            (OLD, "--- /dev/null\n+++ x.spec\n", ADD, changed),
        ] {
            let delta = format!("{header}{hunk}");
            let patch = Patch::parse(delta.as_bytes())?;
            let mut files: BTreeMap<_, _> = names
                .iter()
                .map(|name| (name.to_string(), b"old\n".to_vec()))
                .collect();
            let mut expected = files.clone();
            let result = match update {
                Some((name, "")) => {
                    expected.remove(name);
                    Ok(())
                }
                Some((name, contents)) => {
                    expected.insert(name.to_owned(), contents.as_bytes().to_vec());
                    Ok(())
                }
                None => Err("patch target file does not exist".to_owned()),
            };

            // Expansion loads only the first existing candidate for each section.
            let mut expanded = files.clone();
            let mut loaded = BTreeMap::new();
            if let Some(entry) = patch
                .file_names(0)
                .find_map(|name| expanded.remove_entry(name))
            {
                loaded.insert(entry.0, entry.1);
            }
            assert_eq!(
                patch.apply_file(0, &mut loaded, &mut SearchBudget::default()),
                result,
                "{delta}"
            );
            expanded.extend(loaded);
            assert_eq!(expanded, expected, "{delta}");
            assert_eq!(apply(&mut files, delta.as_bytes()), result, "{delta}");
            assert_eq!(files, expected, "{delta}");
        }
        Ok(())
    }

    #[test]
    fn nearest_hunk_prefers_forward_and_stops_at_the_first_matching_distance() {
        let mut budget = SearchBudget { lines: 2, bytes: 2 };
        assert_eq!(
            locate(&[b"a", b"b", b"a"], &[b"a"], 1, &mut budget),
            Ok(Some(2))
        );
    }

    #[test]
    fn repeated_far_offsets_exhaust_one_shared_search_allowance() {
        use std::fmt::Write as _;
        let mut source = String::new();
        let mut delta = String::from("--- f\n+++ f\n");
        for index in 0..20 {
            let expected = if index % 2 == 0 { 1 } else { 1_999_990 };
            writeln!(source, "line{index}\nb").expect("write source");
            writeln!(delta, "@@ -{expected},2 +1 @@\n-line{index}\n-b\n+x").expect("write hunk");
        }
        // An unmatched tail forces leftward scans, even though the hunks
        // themselves can all apply to consecutive lines at the start.
        source.push_str(&"z\n".repeat(1_000));
        let mut files = BTreeMap::from([("f".to_owned(), source.into_bytes())]);
        let mut budget = SearchBudget {
            lines: 2_500,
            ..Default::default()
        };
        let patch = Patch::parse(delta).expect("valid offset stress patch");
        let error = patch
            .apply_file(0, &mut files, &mut budget)
            .expect_err("bounded search");
        assert!(error.contains(SEARCH_LIMIT), "{error}");
    }

    proptest! {
        #![proptest_config(property_config())]
        #[test]
        fn unified_patch_round_trips(a in "[a-d\n]{0,90}", b in "[a-d\n]{0,90}") {
            prop_assume!(a != b);
            let delta = TextDiff::from_lines(&a, &b)
                .unified_diff()
                .header("a/f", "b/f")
                .to_string();
            let mut files = BTreeMap::from([("f".to_owned(), a.into_bytes())]);
            apply(&mut files, delta.as_bytes()).map_err(TestCaseError::fail)?;
            prop_assert_eq!(files.get("f").map(Vec::as_slice), Some(b.as_bytes()));
        }
    }

    #[test]
    fn unified_fuzz_preserves_shifted_context_and_applies_later_hunks() -> Result<(), String> {
        let mut files = BTreeMap::from([(
            "f".to_owned(),
            b"extra\nchanged lead\nkept\nold\nkept again\nchanged tail\n---\nlast\n".to_vec(),
        )]);
        let patch =
            b"--- a/f\n+++ b/f\n@@ -1,5 +1,5 @@\n lead\n kept\n-old\n+new\n kept again\n tail\n\
                      @@ -7 +7 @@\n-last\n+done\n";
        apply(&mut files, patch)?;
        assert_eq!(
            files["f"],
            b"extra\nchanged lead\nkept\nnew\nkept again\nchanged tail\n---\ndone\n"
        );
        Ok(())
    }

    #[test]
    fn context_diff_supports_omitted_unchanged_sides() -> Result<(), String> {
        let mut files = BTreeMap::from([("f".to_owned(), b"one\ntwo\nthree\n".to_vec())]);
        let patch = b"*** a/f\n--- b/f\n***************\n*** 1,3 ****\n\
                        --- 1,4 ----\n  one\n+ added\n  two\n  three\n";
        apply(&mut files, patch)?;
        assert_eq!(files["f"], b"one\nadded\ntwo\nthree\n");
        let patch =
            b"*** a/f\n--- b/f\n***************\n*** 1,4 ****\n  one\n- added\n  two\n  three\n\
                        --- 1,3 ----\n";
        apply(&mut files, patch)?;
        assert_eq!(files["f"], b"one\ntwo\nthree\n");
        Ok(())
    }

    #[test]
    fn context_diff_applies_replacements_without_a_final_newline() -> Result<(), String> {
        let mut files = BTreeMap::from([("f".to_owned(), b"same\nold".to_vec())]);
        apply(
            &mut files,
            b"*** f\n--- f\n***************\n*** 1,2 ****\n  same\n! old\n\
              \\ No newline at end of file\n--- 1,2 ----\n  same\n! new\n\\ No newline at end of file\n",
        )?;
        assert_eq!(files["f"], b"same\nnew");
        Ok(())
    }

    #[test]
    fn context_insert_without_context_uses_the_preceding_line_number() -> Result<(), String> {
        let mut files = BTreeMap::from([("space name".to_owned(), b"first\nlast\n".to_vec())]);
        apply(
            &mut files,
            b"*** a/space name Wed Aug  2 14:59:15 2017\n\
              --- b/space name Wed Aug  2 14:59:16 2017\n\
              ***************\n*** 1 ****\n--- 2 ----\n+ mid\n",
        )?;
        assert_eq!(files["space name"], b"first\nmid\nlast\n");
        Ok(())
    }
    #[test]
    fn creates_and_deletes_git_files_including_an_empty_file() -> Result<(), String> {
        let mut files = BTreeMap::from([("old".to_owned(), b"delete me\n".to_vec())]);
        let patch = Patch::parse(
            &b"diff --git a/old b/old\ndeleted file mode 100644\n--- a/old\n+++ /dev/null\n\
               @@ -1 +0,0 @@\n-delete me\n\
               diff --git a/empty name b/empty name\nnew file mode 100644\n\
               diff --git a/new b/new\nnew file mode 100644\n--- /dev/null\n+++ b/new\n\
               @@ -0,0 +1 @@\n+keep me\n\\ No newline at end of file\n"[..],
        )?;
        assert!(patch.file_names(1).any(|name| name == "empty name"));
        let mut budget = SearchBudget::default();
        for index in 0..patch.file_count() {
            patch.apply_file(index, &mut files, &mut budget)?;
        }
        assert_eq!(
            files,
            BTreeMap::from([
                ("empty name".to_owned(), Vec::new()),
                ("new".to_owned(), b"keep me".to_vec()),
            ])
        );
        Ok(())
    }

    #[test]
    fn selects_existing_basenames_and_does_not_commit_partial_patches() -> Result<(), String> {
        let mut files = BTreeMap::from([("new".to_owned(), b"one\n".to_vec())]);
        apply(
            &mut files,
            b"--- dir/old\n+++ other/new\n@@ -1 +1 @@\n-one\n+two\n",
        )?;
        assert!(apply(
            &mut files,
            b"--- new\n+++ new\n@@ -1 +1 @@\n-two\n+three\n--- no\n+++ no\n@@ -1 +1 @@\n-x\n+y\n",
        ).is_err());
        assert_eq!(files["new"], b"two\n");
        Ok(())
    }

    #[test]
    fn rejects_reserved_paths_nonregular_modes_and_oversized_output() {
        let mut files = BTreeMap::new();
        assert!(
            apply(
                &mut files,
                b"--- /dev/null\n+++ b/_link\n@@ -0,0 +1 @@\n+link\n"
            )
            .is_err()
        );
        assert!(
            apply(
                &mut files,
                b"--- /dev/null\n+++ b/.bad\n@@ -0,0 +1 @@\n+hidden\n"
            )
            .is_err()
        );
        assert!(
            apply(
                &mut files,
                b"diff --git a/sym b/sym\nnew file mode 120000\n--- /dev/null\n\
                                     +++ b/sym\n@@ -0,0 +1 @@\n+destination\n"
            )
            .is_err()
        );
        files.insert("large".to_owned(), vec![b'\n'; MAX_LINES]);
        assert!(apply(&mut files, b"--- large\n+++ large\n@@ -0,0 +1 @@\n+added\n").is_err());
        assert!(!files.contains_key("_link"));
        assert_eq!(files["large"], vec![b'\n'; MAX_LINES]);
    }
}
