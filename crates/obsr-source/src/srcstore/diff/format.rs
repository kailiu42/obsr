use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display, Write};

use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::layers::LayerFileDiff;
use similar::{ChangeTag, TextDiff};

use super::archive::MemberDiffs;
use super::issues::Issue;
use super::{Budget, DiffEntry, DiffTree, State, View, charge, limit_error, revision};

pub(super) const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const DIFF_SEPARATOR: &str = "===================================================================";

#[derive(Clone, Copy)]
pub(super) enum DisplayLimit {
    Unlimited,
    Limited(usize),
}

impl DisplayLimit {
    pub(super) fn from_option(lines: usize) -> Self {
        if lines == 0 {
            Self::Unlimited
        } else {
            Self::Limited(lines)
        }
    }

    fn permits(self, lines: usize, bytes: usize) -> bool {
        match self {
            Self::Unlimited => true,
            Self::Limited(limit) => lines <= limit && bytes <= limit.saturating_mul(80),
        }
    }
}

#[derive(Default)]
pub(super) struct Delta {
    pub(super) lines: usize,
    pub(super) shown: usize,
    pub(super) body: String,
    binary: bool,
}

impl Delta {
    pub(super) fn binary() -> Self {
        Self {
            binary: true,
            ..Self::default()
        }
    }

    pub(super) fn skipped(lines: usize) -> Self {
        Self {
            lines,
            ..Self::default()
        }
    }

    pub(super) fn compiled(
        old: &[u8],
        new: &[u8],
        limit: DisplayLimit,
        context: usize,
        budget: &mut Budget,
    ) -> Result<Self, ApiError> {
        if old == new {
            return Ok(Self::default());
        }
        let (Some(old), Some(new)) = (text(old), text(new)) else {
            return Ok(Self::binary());
        };
        let nlines = |s: &str| s.split_inclusive('\n').count();
        charge(
            &mut budget.text_lines,
            nlines(old) + nlines(new),
            "too many text lines to compare",
        )?;
        let old: Vec<_> = old.split_inclusive('\n').collect();
        let new: Vec<_> = new.split_inclusive('\n').collect();
        // Myers performs its search inside the unmatched middle. Limit that
        // search deterministically instead of letting scheduling affect output.
        let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
        let suffix = old[prefix..]
            .iter()
            .rev()
            .zip(new[prefix..].iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        let old_middle = old.len() - prefix - suffix;
        let new_middle = new.len() - prefix - suffix;
        charge(
            &mut budget.comparisons,
            old_middle.saturating_mul(new_middle),
            "text comparison exceeds the work limit",
        )?;

        let diff = TextDiff::from_slices(&old, &new);
        let mut delta = Self::default();
        for group in diff.grouped_ops(context) {
            let Some(first) = group.first() else { continue };
            let Some(last) = group.last() else { continue };
            let old_range = first.old_range().start..last.old_range().end;
            let new_range = first.new_range().start..last.new_range().end;
            let header = format!(
                "@@ -{},{} +{},{} @@\n",
                old_range.start + usize::from(!old_range.is_empty()),
                old_range.len(),
                new_range.start + usize::from(!new_range.is_empty()),
                new_range.len(),
            );
            delta.push_line(&[&header], limit)?;
            for op in group {
                for change in diff.iter_changes(&op) {
                    let prefix = match change.tag() {
                        ChangeTag::Equal => " ",
                        ChangeTag::Delete => "-",
                        ChangeTag::Insert => "+",
                    };
                    let value = change.value();
                    if value.ends_with('\n') {
                        delta.push_line(&[prefix, value], limit)?;
                    } else {
                        delta.push_line(&[prefix, value, "\n"], limit)?;
                        delta.push_line(&["\\ No newline at end of file\n"], limit)?;
                    }
                }
            }
        }
        Ok(delta)
    }

    fn push_line(&mut self, pieces: &[&str], limit: DisplayLimit) -> Result<(), ApiError> {
        let end = self.body.len() + pieces.iter().map(|part| part.len()).sum::<usize>();
        self.lines += 1;
        if limit.permits(self.lines, end) {
            if end > MAX_OUTPUT_BYTES {
                return Err(limit_error("text diff exceeds the output byte limit"));
            }
            self.shown += 1;
            for part in pieces {
                self.body.push_str(part);
            }
        }
        Ok(())
    }

    fn plain(
        &self,
        out: &mut Bounded,
        state: State,
        old: Label<'_>,
        new: Label<'_>,
    ) -> fmt::Result {
        if self.binary {
            match state {
                State::Added => writeln!(out, "Binary file {new} added")?,
                State::Deleted => writeln!(out, "Binary file {old} deleted")?,
                _ if old == new => writeln!(out, "Binary file {old} differs")?,
                _ => writeln!(out, "Binary files {old} and {new} differ")?,
            }
        }
        out.write_str(&self.body)?;
        if self.lines > self.shown {
            if self.shown == 0 {
                writeln!(out, "({} lines skipped)", self.lines)?;
            } else {
                writeln!(out, "({} more lines skipped)", self.lines - self.shown)?;
            }
        }
        Ok(())
    }

    fn xml(&self, out: &mut Bounded) -> fmt::Result {
        out.write_str("      <diff")?;
        if self.binary {
            out.write_str(" binary=\"1\"")?;
        }
        write!(out, " lines=\"{}\"", self.lines)?;
        if self.shown != self.lines {
            write!(out, " shown=\"{}\"", self.shown)?;
        }
        if self.body.is_empty() {
            out.write_str("/>\n")
        } else {
            out.write_char('>')?;
            escape(out, &self.body, Xml::Text)?;
            out.write_str("</diff>\n")
        }
    }
}

fn text(input: &[u8]) -> Option<&str> {
    let value = std::str::from_utf8(input).ok()?;
    let sample = &input[..input.len().min(4096)];
    let controls = sample
        .iter()
        .filter(|&&ch| matches!(ch, 0..=7 | 14..=31))
        .count();
    (!input.contains(&0) && controls * 40 <= sample.len()).then_some(value)
}

pub(in crate::srcstore) fn layer_file_diff(
    path: &str,
    old: Option<(u32, &[u8])>,
    new: Option<(u32, &[u8])>,
) -> Result<LayerFileDiff, ApiError> {
    if old == new {
        return Ok(LayerFileDiff::Unchanged);
    }
    let mut delta = Delta::compiled(
        old.map_or(&[], |(_, bytes)| bytes),
        new.map_or(&[], |(_, bytes)| bytes),
        DisplayLimit::Unlimited,
        3,
        &mut Budget::default(),
    )?;
    if delta.binary {
        return Ok(LayerFileDiff::Binary);
    }

    let mut header = Bounded::default();
    let left = PatchPath { side: 'a', path };
    let right = PatchPath { side: 'b', path };
    (|| {
        writeln!(header, "diff --git {left} {right}")?;
        match (old, new) {
            (Some((before, _)), Some((after, _))) if before != after => {
                writeln!(header, "old mode {before:o}\nnew mode {after:o}")?;
            }
            (None, Some((mode, _))) => writeln!(header, "new file mode {mode:o}")?,
            (Some((mode, _)), None) => writeln!(header, "deleted file mode {mode:o}")?,
            _ => {}
        }
        if !delta.body.is_empty() {
            if old.is_some() {
                writeln!(header, "--- {left}")?;
            } else {
                writeln!(header, "--- /dev/null")?;
            }
            if new.is_some() {
                writeln!(header, "+++ {right}")?;
            } else {
                writeln!(header, "+++ /dev/null")?;
            }
        }
        Ok(())
    })()
    .map_err(output_error)?;
    if delta.body.len() + header.0.len() > MAX_OUTPUT_BYTES {
        return Err(limit_error("text diff exceeds the output byte limit"));
    }
    delta.body.insert_str(0, &header.0);
    Ok(LayerFileDiff::Text { patch: delta.body })
}

// Tree paths rule out control characters but preserve quotes, spaces and backslashes.
struct PatchPath<'a> {
    side: char,
    path: &'a str,
}

impl Display for PatchPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.contains([' ', '"', '\\']) {
            write!(f, "\"{}/", self.side)?;
            for ch in self.path.chars() {
                if matches!(ch, '"' | '\\') {
                    f.write_char('\\')?;
                }
                f.write_char(ch)?;
            }
            f.write_char('"')
        } else {
            write!(f, "{}/{}", self.side, self.path)
        }
    }
}

type File<'a> = Option<(&'a str, &'a DiffEntry)>;

pub(super) struct Output<'a> {
    out: Bounded,
    view: View,
    old: &'a DiffTree,
    new: &'a DiffTree,
    files_open: bool,
    section: Option<&'static str>,
    deleted: bool,
}

impl<'a> Output<'a> {
    pub(super) fn new(view: View, old: &'a DiffTree, new: &'a DiffTree) -> Self {
        Self {
            out: Bounded::default(),
            view,
            old,
            new,
            files_open: false,
            section: None,
            deleted: false,
        }
    }

    pub(super) fn start_xml(&mut self, key: &str) -> Result<(), ApiError> {
        (|| {
            writeln!(self.out, "<sourcediff key=\"{key}\">")?;
            self.out.tree("old", self.old)?;
            self.out.tree("new", self.new)
        })()
        .map_err(output_error)
    }

    pub(super) fn file(
        &mut self,
        state: State,
        old: File<'_>,
        new: File<'_>,
        delta: Option<&Delta>,
    ) -> Result<(), ApiError> {
        let name = new.or(old).map_or("", |(name, _)| name);
        match self.view {
            View::Xml => self.xml_file(state, old, new, delta),
            View::Plain => self.plain_file(state, old.map(|x| x.0), new.map(|x| x.0), delta),
            View::Unified => {
                let old_name = old.map_or(name, |x| x.0);
                let new_name = new.map_or(name, |x| x.0);
                (|| {
                    if old_name == new_name {
                        writeln!(self.out, "Index: {}\n{DIFF_SEPARATOR}", LineName(name))?;
                    } else {
                        writeln!(
                            self.out,
                            "Index: {} -> {}\n{DIFF_SEPARATOR}",
                            LineName(old_name),
                            LineName(new_name)
                        )?;
                    }
                    if let Some(delta) = delta {
                        let old = Label {
                            name: old_name,
                            revision: old.and_then(|_| revision(self.old)),
                            missing: old.is_none().then_some("added"),
                        };
                        let new = Label {
                            name: new_name,
                            revision: new.and_then(|_| revision(self.new)),
                            missing: new.is_none().then_some("deleted"),
                        };
                        writeln!(self.out, "--- {old}\n+++ {new}")?;
                        delta.plain(&mut self.out, state, old, new)?;
                    }
                    Ok(())
                })()
            }
        }
        .map_err(output_error)
    }

    fn xml_file(
        &mut self,
        state: State,
        old: File<'_>,
        new: File<'_>,
        delta: Option<&Delta>,
    ) -> fmt::Result {
        if !self.files_open {
            self.out.write_str("  <files>\n")?;
            self.files_open = true;
        }
        writeln!(self.out, "    <file state=\"{}\">", state.as_str())?;
        for (tag, side) in [("old", old), ("new", new)] {
            if let Some((name, entry)) = side {
                write!(self.out, "      <{tag} name=\"")?;
                escape(&mut self.out, name, Xml::Attribute)?;
                writeln!(
                    self.out,
                    "\" md5=\"{}\" size=\"{}\"/>",
                    entry.md5, entry.size
                )?;
            }
        }
        if let Some(delta) = delta {
            delta.xml(&mut self.out)?;
        }
        self.out.write_str("    </file>\n")
    }

    pub(super) fn finish_files(&mut self) -> Result<(), ApiError> {
        let end = if self.files_open {
            "  </files>\n"
        } else {
            "  <files/>\n"
        };
        self.out.write_str(end).map_err(output_error)
    }

    pub(super) fn issues(&mut self, issues: &[Issue]) -> Result<(), ApiError> {
        (|| {
            if issues.is_empty() {
                return self.out.write_str("  <issues/>\n");
            }
            self.out.write_str("  <issues>\n")?;
            for issue in issues {
                write!(
                    self.out,
                    "    <issue state=\"{}\" tracker=\"{}\" name=\"",
                    issue.state.as_str(),
                    issue.tracker
                )?;
                escape(&mut self.out, &issue.name, Xml::Attribute)?;
                self.out.write_str("\" label=\"")?;
                escape(&mut self.out, &issue.label, Xml::Attribute)?;
                self.out.write_str("\" url=\"")?;
                escape(&mut self.out, &issue.url, Xml::Attribute)?;
                self.out.write_str("\"/>\n")?;
            }
            self.out.write_str("  </issues>\n")
        })()
        .map_err(output_error)
    }

    pub(super) fn finish(mut self) -> Result<String, ApiError> {
        if self.view == View::Xml {
            self.out
                .write_str("</sourcediff>\n")
                .map_err(output_error)?;
        }
        Ok(self.out.0)
    }

    pub(super) fn plain_file_list(
        &mut self,
        old: &BTreeMap<String, DiffEntry>,
        new: &BTreeMap<String, DiffEntry>,
        selected: &BTreeSet<String>,
    ) -> Result<(), ApiError> {
        (|| {
            for (label, side, other) in [("old", old, new), ("new", new, old)] {
                let mut first = true;
                for name in side.keys().filter(|name| {
                    !other.contains_key(*name) && (selected.is_empty() || selected.contains(*name))
                }) {
                    if first {
                        writeln!(self.out, "\n{label}:\n----")?;
                        first = false;
                    }
                    writeln!(self.out, "  {}", LineName(name))?;
                }
            }
            Ok(())
        })()
        .map_err(output_error)
    }

    pub(super) fn plain_deletions<'n>(
        &mut self,
        names: impl Iterator<Item = &'n str>,
    ) -> Result<(), ApiError> {
        (|| {
            self.out.write_str("\n++++++ deleted files:\n")?;
            for name in names {
                writeln!(self.out, "--- {}", LineName(name))?;
            }
            Ok(())
        })()
        .map_err(output_error)
    }

    fn plain_file(
        &mut self,
        state: State,
        old: Option<&str>,
        new: Option<&str>,
        delta: Option<&Delta>,
    ) -> fmt::Result {
        self.plain_heading(state, old, new)?;
        if let Some(delta) = delta {
            let name = new.or(old).unwrap_or_default();
            self.plain_delta(state, old.unwrap_or(name), new.unwrap_or(name), delta)?;
        }
        Ok(())
    }

    fn plain_heading(&mut self, state: State, old: Option<&str>, new: Option<&str>) -> fmt::Result {
        let name = new.or(old).unwrap_or_default();
        let section = section(name);
        if self.section != Some(section) {
            if section == "other" {
                if state != State::Deleted && !self.out.0.is_empty() {
                    self.out.write_str("\nother changes:\n--------------\n")?;
                }
            } else {
                writeln!(self.out, "\n{section} files:")?;
                self.out.write_str(&"--------------"[..section.len() + 7])?;
                self.out.write_char('\n')?;
            }
            self.deleted = false;
            self.section = Some(section);
        }
        match (section, state, old, new) {
            ("other", _, Some(left), Some(right)) if left != right => {
                writeln!(
                    self.out,
                    "\n++++++ {} -> {}",
                    LineName(left),
                    LineName(right)
                )
            }
            ("other", State::Added, _, _) => {
                writeln!(self.out, "\n++++++ {} (new)", LineName(name))
            }
            ("other", State::Deleted, _, _) => {
                writeln!(self.out, "\n++++++ {} (deleted)", LineName(name))
            }
            ("other", _, _, _) => writeln!(self.out, "\n++++++ {}", LineName(name)),
            (_, State::Added, _, _) => writeln!(self.out, "\n++++++ new {section} file:"),
            (_, State::Deleted, _, _) => {
                if !self.deleted {
                    writeln!(self.out, "\n++++++ deleted {section} files:")?;
                    self.deleted = true;
                }
                writeln!(self.out, "--- {}", LineName(name))
            }
            _ => Ok(()),
        }
    }

    fn plain_delta(&mut self, state: State, old: &str, new: &str, delta: &Delta) -> fmt::Result {
        let old = Label::plain(old);
        let new = Label::plain(new);
        writeln!(self.out, "--- {old}\n+++ {new}")?;
        delta.plain(&mut self.out, state, old, new)
    }

    pub(super) fn archive(
        &mut self,
        state: State,
        old: File<'_>,
        new: File<'_>,
        members: MemberDiffs<'_>,
        filtered: bool,
    ) -> Result<(), ApiError> {
        (|| {
            if self.view == View::Plain {
                self.plain_heading(state, old.map(|x| x.0), new.map(|x| x.0))?;
            }
            if let Some(skipped) = members.skipped {
                if self.view == View::Xml && !filtered {
                    self.xml_file(state, old, new, Some(&skipped))?;
                } else if self.view == View::Plain {
                    skipped.plain(&mut self.out, state, Label::plain(""), Label::plain(""))?;
                }
                return Ok(());
            }
            if members.files.is_empty() && self.view == View::Xml && !filtered {
                self.xml_file(state, old, new, None)?;
            }
            for member in members.files {
                let left = member
                    .old
                    .as_ref()
                    .map(|(name, entry)| (name.as_str(), *entry));
                let right = member
                    .new
                    .as_ref()
                    .map(|(name, entry)| (name.as_str(), *entry));
                if self.view == View::Xml {
                    self.xml_file(member.state, left, right, member.delta.as_ref())?;
                } else if let Some(delta) = member.delta {
                    let name = right.or(left).map_or("", |x| member_name(x.0));
                    self.plain_delta(
                        member.state,
                        left.map_or(name, |x| member_name(x.0)),
                        right.map_or(name, |x| member_name(x.0)),
                        &delta,
                    )?;
                } else if let (Some(left), Some(right)) = (left, right) {
                    writeln!(
                        self.out,
                        "{} (renamed from {})",
                        LineName(member_name(right.0)),
                        LineName(member_name(left.0))
                    )?;
                }
            }
            Ok(())
        })()
        .map_err(output_error)
    }
}

fn member_name(path: &str) -> &str {
    path.split_once('/').map_or(path, |(_, name)| name)
}

pub(super) fn section_rank(name: &str) -> usize {
    ["changes", "spec", "dsc"]
        .iter()
        .position(|&suffix| name.rsplit_once('.').is_some_and(|(_, ext)| ext == suffix))
        .unwrap_or(3)
}

fn section(name: &str) -> &'static str {
    ["changes", "spec", "dsc", "other"][section_rank(name)]
}

struct LineName<'a>(&'a str);

impl Display for LineName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for ch in self.0.chars() {
            match ch {
                '\n' => f.write_str("\\n")?,
                '\r' => f.write_str("\\r")?,
                '\t' => f.write_str("\\t")?,
                ch if ch.is_control() => write!(f, "\\u{{{:x}}}", u32::from(ch))?,
                ch => f.write_char(ch)?,
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Label<'a> {
    name: &'a str,
    revision: Option<&'a str>,
    missing: Option<&'static str>,
}

impl<'a> Label<'a> {
    fn plain(name: &'a str) -> Self {
        Self {
            name,
            revision: None,
            missing: None,
        }
    }
}

impl Display for Label<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", LineName(self.name))?;
        if let Some(revision) = self.revision {
            write!(f, " (revision {})", LineName(revision))?;
        }
        if let Some(state) = self.missing {
            write!(f, " ({state})")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Bounded(String);

impl Write for Bounded {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if value.len() > MAX_OUTPUT_BYTES - self.0.len() {
            return Err(fmt::Error);
        }
        self.0.push_str(value);
        Ok(())
    }
}

impl Bounded {
    fn tree(&mut self, tag: &str, tree: &DiffTree) -> fmt::Result {
        write!(self, "  <{tag} project=\"")?;
        escape(self, &tree.project, Xml::Attribute)?;
        self.write_str("\" package=\"")?;
        escape(self, &tree.package, Xml::Attribute)?;
        self.write_str("\" rev=\"")?;
        escape(self, revision(tree).unwrap_or("0"), Xml::Attribute)?;
        self.write_str("\" srcmd5=\"")?;
        escape(self, &tree.srcmd5, Xml::Attribute)?;
        self.write_str("\"/>\n")
    }
}

fn output_error(_: fmt::Error) -> ApiError {
    limit_error("source diff exceeds the output byte limit")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Xml {
    Attribute,
    Text,
}

fn escape(out: &mut Bounded, value: &str, context: Xml) -> fmt::Result {
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        let replacement = match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' if context == Xml::Attribute => "&quot;",
            '\t' if context == Xml::Attribute => "&#9;",
            '\n' if context == Xml::Attribute => "&#10;",
            '\r' => "&#13;",
            '\0'..='\u{8}' | '\u{b}'..='\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => {
                "\u{fffd}"
            }
            _ => continue,
        };
        out.write_str(&value[start..index])?;
        out.write_str(replacement)?;
        start = index + ch.len_utf8();
    }
    out.write_str(&value[start..])
}
