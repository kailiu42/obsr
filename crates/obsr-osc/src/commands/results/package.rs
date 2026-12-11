use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write;

use anyhow::{Context as _, Result, ensure};
use obsr_model::xml::ResultList;
use obsr_model::xml::result::{BuildStatus, RepositoryResult};
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer, XmlVersion};

use super::{Args, in_flavors, statuses};
use crate::errors::{failure, wrong_args};

struct Row<'a> {
    target: &'a RepositoryResult,
    package: Option<&'a str>,
    code: Option<&'a str>,
    details: Option<Cow<'a, str>>,
    dirty: bool,
    repository_only: bool,
}

impl<'a> Row<'a> {
    fn new(target: &'a RepositoryResult, status: Option<&'a BuildStatus>) -> Self {
        let repo_code = target.code.as_ref().map(|code| code.as_str());
        let repo_details = target.details.as_deref();
        let (package, code, details) = match status {
            Some(status) => {
                let package = status.package.as_ref().map(|package| package.as_str());
                if repo_code == Some("broken") {
                    (
                        package,
                        repo_code,
                        repo_details.map(|details| Cow::Owned(format!("repository: {details}"))),
                    )
                } else {
                    let code = status.code.as_ref().map_or("", |code| code.as_str());
                    let details = status.details.first().map_or(repo_details, |details| {
                        (!details.is_empty()).then_some(details.as_str())
                    });
                    (package, Some(code), details.map(Cow::Borrowed))
                }
            }
            None => (Some(""), repo_code, repo_details.map(Cow::Borrowed)),
        };
        Self {
            target,
            package,
            code,
            details,
            dirty: target.dirty == Some(true) || repo_code == Some("blocked"),
            repository_only: status.is_none(),
        }
    }

    fn display_package(&self) -> &str {
        if self.repository_only {
            "_repository"
        } else {
            self.package.unwrap_or("None")
        }
    }

    fn status(&self, verbose: bool) -> Cow<'_, str> {
        let code = self.code.unwrap_or("None");
        let detail = self.details.as_deref();
        let status = match (verbose, detail) {
            (true, Some(detail)) if matches!(code, "unresolvable" | "expansion error") => {
                Cow::Owned(format!(
                    "{code}: \n      {}",
                    detail.replace(',', "\n     ")
                ))
            }
            (true, Some(detail)) => Cow::Owned(format!("{code}: {detail}")),
            (false, Some(detail)) if code == "scheduled" && !detail.is_empty() => {
                Cow::Owned(format!("{code}*"))
            }
            _ => Cow::Borrowed(code),
        };
        if self.dirty {
            Cow::Owned(if verbose {
                format!("outdated (was: {status})")
            } else {
                format!("{status}*")
            })
        } else if code == "succeeded"
            && !self
                .target
                .code
                .as_ref()
                .is_some_and(|code| code.as_str() == "published")
        {
            Cow::Owned(if verbose {
                format!("{status}(unpublished)")
            } else {
                format!("{status}*")
            })
        } else {
            status
        }
    }

    fn field<'b>(&'b self, name: &str, status: &'b str) -> Result<Option<&'b str>> {
        Ok(match name {
            "project" | "prj" => Some(self.target.project.as_str()),
            "repository" | "repo" | "rep" => Some(self.target.repository.as_str()),
            "arch" => Some(self.target.arch.as_str()),
            "package" | "pac" => self.package,
            "pkg" if self.repository_only => Some(self.display_package()),
            "pkg" => self.package,
            "state" => self.target.state.as_ref().map(|state| state.as_str()),
            "repostate" => self.target.code.as_ref().map(|code| code.as_str()),
            "dirty" => Some(if self.dirty { "True" } else { "False" }),
            "code" => self.code,
            "details" => self.details.as_deref(),
            "status" => Some(status),
            _ => return Err(failure(format!("Unknown format field: {name}"))),
        })
    }
}

fn rows(results: &ResultList) -> impl Iterator<Item = Row<'_>> {
    results.results.iter().flat_map(|target| {
        let mut entries = statuses(target).peekable();
        let fallback = (entries.peek().is_none()).then(|| Row::new(target, None));
        entries
            .map(move |status| Row::new(target, Some(status)))
            .chain(fallback)
    })
}

pub(super) fn write_text(
    out: &mut impl Write,
    results: &ResultList,
    args: &Args,
    flavors: &[String],
    code_filter: Option<&str>,
    verbose: bool,
) -> Result<bool> {
    let mut failed = false;
    let mut printed = false;
    for row in rows(results) {
        if (!args.show_excluded && row.code == Some("excluded"))
            || (!flavors.is_empty() && !in_flavors(row.display_package(), flavors))
        {
            continue;
        }
        failed |= matches!(row.code, Some("failed" | "broken" | "unresolvable"));
        if code_filter.is_some() && code_filter != row.code {
            continue;
        }
        let status = row.status(verbose);
        if let Some(template) = &args.format {
            write_format(out, template, &row, &status)?;
            writeln!(out)?;
        } else {
            writeln!(
                out,
                "{:<20} {:<10} {:<30} {status}",
                row.target.repository.as_str(),
                row.target.arch.as_str(),
                row.display_package()
            )?;
        }
        printed = true;
    }
    if !printed {
        writeln!(out)?;
    }
    Ok(failed)
}

fn write_format(out: &mut impl Write, mut format: &str, row: &Row<'_>, status: &str) -> Result<()> {
    while let Some((prefix, directive)) = format.split_once('%') {
        out.write_all(prefix.as_bytes())?;
        if let Some(rest) = directive.strip_prefix('%') {
            out.write_all(b"%")?;
            format = rest;
            continue;
        }
        let (field, mut rest) = directive
            .strip_prefix('(')
            .and_then(|directive| directive.split_once(')'))
            .ok_or_else(|| failure("Invalid result format: expected %(field)s"))?;
        let left_align = rest.starts_with('-');
        if left_align {
            rest = &rest[1..];
        }
        let (width, rest) = take_number(rest);
        let width: usize = width.parse().unwrap_or_default();
        let (precision, rest) = if let Some(rest) = rest.strip_prefix('.') {
            let (precision, rest) = take_number(rest);
            (Some(precision.parse::<usize>().unwrap_or_default()), rest)
        } else {
            (None, rest)
        };
        format = rest
            .strip_prefix('s')
            .ok_or_else(|| failure("Invalid result format: expected a string conversion"))?;
        let value = row.field(field, status)?.unwrap_or("None");
        let value = precision
            .and_then(|precision| value.char_indices().nth(precision))
            .map_or(value, |(index, _)| &value[..index]);
        if left_align {
            write!(out, "{value:<width$}")?;
        } else {
            write!(out, "{value:>width$}")?;
        }
    }
    out.write_all(format.as_bytes())?;
    Ok(())
}

fn take_number(value: &str) -> (&str, &str) {
    let len = value.bytes().take_while(u8::is_ascii_digit).count();
    value.split_at(len)
}

pub(super) fn write_csv(
    out: &mut impl Write,
    results: &ResultList,
    args: &Args,
    flavors: &[String],
) -> Result<()> {
    const DEFAULT: &[&str] = &[
        "repository",
        "arch",
        "package",
        "state",
        "dirty",
        "code",
        "details",
    ];
    let columns;
    let fields = if let Some(format) = &args.format {
        columns = format.split(',').collect::<Vec<_>>();
        let unknown: BTreeSet<&str> = columns
            .iter()
            .copied()
            .filter(|field| *field != "project" && !DEFAULT.contains(field))
            .collect();
        if !unknown.is_empty() {
            return Err(wrong_args(format!(
                "Unknown format fields: {}",
                unknown.into_iter().collect::<String>()
            )));
        }
        columns.as_slice()
    } else {
        DEFAULT
    };
    for row in rows(results) {
        if !flavors.is_empty()
            && (row.repository_only
                || !row
                    .package
                    .is_some_and(|package| in_flavors(package, flavors)))
        {
            continue;
        }
        for (index, field) in fields.iter().enumerate() {
            if index != 0 {
                out.write_all(b",")?;
            }
            out.write_all(b"\"")?;
            let value = row.field(field, "")?.unwrap_or_default();
            for (index, part) in value.split('"').enumerate() {
                if index != 0 {
                    out.write_all(b"\"\"")?;
                }
                out.write_all(part.as_bytes())?;
            }
            out.write_all(b"\"")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

pub(super) fn write_filtered_xml(
    out: &mut impl Write,
    xml: &[u8],
    flavors: &[String],
) -> Result<()> {
    let mut reader = Reader::from_str(std::str::from_utf8(xml)?);
    let mut writer = Writer::new_with_indent(out, b' ', 2);
    let mut depth = 0;
    let mut result = None;
    let mut result_written = false;
    let mut pending = None;
    let mut text = String::new();
    loop {
        let event = reader.read_event()?;
        match event {
            Event::Text(content) if depth > 2 => {
                text.push_str(&content.xml_content(XmlVersion::Implicit1_0));
                continue;
            }
            Event::CData(content) if depth > 2 => {
                text.push_str(&content.xml_content(XmlVersion::Implicit1_0));
                continue;
            }
            Event::GeneralRef(ref reference) if depth > 2 => {
                if let Some(character) = reference.resolve_char_ref()? {
                    text.push(character);
                } else {
                    text.push_str(
                        quick_xml::escape::resolve_xml_entity(reference)
                            .context("unknown entity in results XML")?,
                    );
                }
                continue;
            }
            Event::Comment(_) | Event::PI(_) => continue,
            _ => {}
        }
        if !text.trim().is_empty() {
            flush_start(&mut writer, &mut pending)?;
            let escaped = quick_xml::escape::partial_escape(text.as_str());
            writer.write_event(Event::Text(BytesText::from_escaped(ascii(&escaped)?)))?;
        }
        text.clear();
        let empty = matches!(&event, Event::Empty(_));
        match event {
            Event::Start(tag) if depth == 1 => {
                flush_start(&mut writer, &mut pending)?;
                result = Some(tag);
                result_written = false;
                depth += 1;
            }
            Event::Start(tag) | Event::Empty(tag) if depth == 2 => {
                let selected = tag
                    .try_get_attribute("package")?
                    .map(|attribute| {
                        attribute
                            .normalized_value(XmlVersion::Implicit1_0)
                            .map(|name| in_flavors(&name, flavors))
                    })
                    .transpose()?
                    .unwrap_or(false);
                if !selected {
                    if !empty {
                        reader.read_to_end(tag.name())?;
                    }
                    continue;
                }
                if let Some(result) = result.take() {
                    writer.write_event(Event::Start(normalize_tag(&result, false)?))?;
                }
                result_written = true;
                if empty {
                    writer.write_event(Event::Empty(normalize_tag(&tag, true)?))?;
                } else {
                    pending = Some(tag);
                    depth += 1;
                }
            }
            Event::End(end) if depth == 2 => {
                if result_written {
                    writer.write_event(Event::End(end))?;
                }
                depth -= 1;
            }
            Event::Start(tag) => {
                flush_start(&mut writer, &mut pending)?;
                pending = Some(tag);
                depth += 1;
            }
            Event::Empty(tag) if depth > 2 => {
                flush_start(&mut writer, &mut pending)?;
                writer.write_event(Event::Empty(normalize_tag(&tag, true)?))?;
            }
            Event::End(end) => {
                depth -= 1;
                if let Some(tag) = pending.take() {
                    writer.write_event(Event::Empty(normalize_tag(&tag, true)?))?;
                } else {
                    writer.write_event(Event::End(end))?;
                }
            }
            Event::Eof => {
                ensure!(depth == 0, "unexpected end of build results XML");
                return Ok(());
            }
            _ => {}
        }
    }
}

fn flush_start<W: Write>(
    writer: &mut Writer<W>,
    pending: &mut Option<BytesStart<'_>>,
) -> Result<()> {
    if let Some(tag) = pending.take() {
        writer.write_event(Event::Start(normalize_tag(&tag, false)?))?;
    }
    Ok(())
}

fn normalize_tag(tag: &BytesStart<'_>, empty: bool) -> Result<BytesStart<'static>> {
    let name = tag.name();
    let name = name.as_ref();
    let mut output = String::from(name);
    for attr in tag.attributes() {
        let attr = attr?;
        let value = attr.normalized_value(XmlVersion::Implicit1_0)?;
        write!(&mut output, " {}=\"", attr.key.as_ref())?;
        for character in value.chars() {
            match character {
                '&' => output.push_str("&amp;"),
                '<' => output.push_str("&lt;"),
                '>' => output.push_str("&gt;"),
                '"' => output.push_str("&quot;"),
                '\t' => output.push_str("&#09;"),
                '\n' => output.push_str("&#10;"),
                '\r' => output.push_str("&#13;"),
                c if c.is_ascii() => output.push(c),
                c => write!(&mut output, "&#{};", u32::from(c))?,
            }
        }
        output.push('"');
    }
    if empty {
        output.push(' ');
    }
    Ok(BytesStart::from_content(output, name.len()))
}

fn ascii(text: &str) -> Result<Cow<'_, str>> {
    if text.is_ascii() {
        return Ok(Cow::Borrowed(text));
    }
    let mut output = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_ascii() {
            output.push(character);
        } else {
            write!(&mut output, "&#{};", u32::from(character))?;
        }
    }
    Ok(Cow::Owned(output))
}
