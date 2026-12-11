use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::ConfigError;

pub(super) type Options<'a> = HashMap<String, Cow<'a, str>>;

pub(super) struct Section<'a> {
    pub(super) name: &'a str,
    pub(super) options: Options<'a>,
}

pub(super) fn parse<'a>(path: &Path, content: &'a str) -> Result<Vec<Section<'a>>, ConfigError> {
    let mut sections: Vec<Section<'a>> = Vec::new();
    let mut names = HashSet::new();
    let mut previous_option: Option<String> = None;
    for (index, line) in content.lines().enumerate() {
        let syntax = |reason| ConfigError::Ini {
            path: path.to_owned(),
            line: index + 1,
            reason,
        };
        if line.trim().is_empty()
            || line.starts_with(['#', ';'])
            || (line.starts_with(['r', 'R'])
                && line
                    .split_whitespace()
                    .next()
                    .is_some_and(|word| word.eq_ignore_ascii_case("rem")))
        {
            continue;
        }

        if line.starts_with(char::is_whitespace)
            && let Some(key) = previous_option.as_deref()
            && let Some(value) = sections.last_mut().and_then(|s| s.options.get_mut(key))
        {
            let continued = without_comment(line).trim();
            if !continued.is_empty() {
                let value = value.to_mut();
                value.push('\n');
                value.push_str(continued);
            }
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            let name = without_comment(header)
                .trim_end()
                .strip_suffix(']')
                .filter(|name| !name.is_empty())
                .ok_or_else(|| syntax("invalid section header"))?;
            if !names.insert(name) {
                return Err(syntax("duplicate section"));
            }
            sections.push(Section {
                name,
                options: Options::new(),
            });
            previous_option = None;
            continue;
        }

        let section = sections
            .last_mut()
            .ok_or_else(|| syntax("option before any section"))?;
        let (key, value) = line
            .split_once(['=', ':'])
            .filter(|(key, _)| !key.trim().is_empty())
            .ok_or_else(|| syntax("expected an option assignment"))?;
        let key = key.trim().to_lowercase();
        let value = empty_quotes(without_comment(value).trim());
        if section
            .options
            .insert(key.clone(), Cow::Borrowed(value))
            .is_some()
        {
            return Err(syntax("duplicate option"));
        }
        previous_option = Some(key);
    }
    Ok(sections)
}

fn without_comment(value: &str) -> &str {
    for (index, _) in value.match_indices(';') {
        if value[..index].ends_with(char::is_whitespace) {
            return &value[..index];
        }
    }
    value
}

pub(super) fn empty_quotes(value: &str) -> &str {
    if value == "\"\"" { "" } else { value }
}
