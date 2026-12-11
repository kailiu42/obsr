use std::borrow::Cow;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use obsr_osc_core::config::GeneralOptions;
use obsr_osc_core::diff::source_file_diff;
use obsr_osc_core::store::Store;
use obsr_osc_core::wc::diff::Unversioned;
use obsr_osc_core::wc::{FileState, PackageWc};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::errors::failure;

const DELIMITER: &str = "--This line, and those below, will be ignored--\n";
const CHANGE_SEPARATOR: &str =
    "-------------------------------------------------------------------";
const TEMPLATE_LINES: usize = 30;
const BACKUP_AGE: Duration = Duration::from_secs(24 * 60 * 60);
static BACKUPS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

pub(crate) struct MessagePackage<'a> {
    pub wc: &'a PackageWc,
    pub display: &'a Path,
    pub files: &'a [String],
}

pub(crate) async fn prepare<'a>(
    store: &Store,
    packages: impl IntoIterator<Item = MessagePackage<'a>>,
    general: &GeneralOptions,
) -> Result<String> {
    let existing = store.read_file("_commit_msg")?;
    let mut footer = String::new();
    let mut changelog = Vec::new();
    for package in packages {
        let states = if package.files.is_empty() {
            package.wc.statuses(general)?
        } else {
            package
                .files
                .iter()
                .map(|name| Ok((name.clone(), package.wc.status(name, general)?)))
                .collect::<Result<_>>()?
        };
        let changed: Vec<_> = states
            .iter()
            .filter(|(_, state)| !matches!(state, FileState::Unchanged | FileState::Unversioned))
            .collect();
        if changed.is_empty() {
            continue;
        }
        for (name, state) in &changed {
            writeln!(
                footer,
                "{state}    {}",
                package.display.join(name).display()
            )?;
        }
        let display = if package.display.as_os_str().is_empty() {
            Path::new(".")
        } else {
            package.display
        };
        writeln!(footer, "\nDiff for working copy: {}", display.display())?;
        let files: Vec<_> = changed
            .iter()
            .filter_map(|(name, state)| (**state != FileState::Missing).then_some(name.as_str()))
            .collect();
        if !files.is_empty() {
            let diff = package
                .wc
                .local_diff(&files, Unversioned::Ignore, general)?;
            footer.push_str(&decode_diff(&diff));
            footer.push('\n');
        }
        if existing.is_none() {
            append_changelog(&mut changelog, package.wc, &changed)?;
        }
    }
    let message = if footer.is_empty() {
        String::new()
    } else {
        let template = if let Some(raw) = &existing {
            decode(raw).into_owned()
        } else {
            let changelog = changelog
                .strip_prefix(&[String::new()])
                .unwrap_or(&changelog);
            changelog.join("\n")
        };
        edit(&template, footer.trim_end_matches('\n')).await?
    };
    if message.is_empty() {
        store.write_file("_commit_msg", None)?;
    } else {
        store.write_string("_commit_msg", Some(&message))?;
    }
    Ok(message)
}

fn append_changelog(
    changes: &mut Vec<String>,
    wc: &PackageWc,
    statuses: &[(&String, &FileState)],
) -> Result<()> {
    let mut diff = Vec::new();
    for &(name, state) in statuses
        .iter()
        .filter(|(name, _)| name.ends_with(".changes"))
    {
        match state {
            FileState::Modified => {
                let listing = wc.store.files()?;
                let revision = match listing.rev.as_ref() {
                    Some(obsr_model::xml::directory::DirectoryRevision::Revision(rev)) => {
                        rev.as_str()
                    }
                    _ => "None",
                };
                let old = fs::read(wc.store.sources_get_path(name)?)?;
                let new = fs::read(wc.store.root().join(name))?;
                diff.extend(source_file_diff(name, revision, &old, &new));
            }
            FileState::Added => {
                let file = fs::read(wc.store.root().join(name))?;
                for line in file.split_inclusive(|&byte| byte == b'\n') {
                    diff.push(b'+');
                    diff.extend_from_slice(line);
                }
            }
            _ => {}
        }
    }
    for line in diff.split(|&byte| byte == b'\n').skip(3) {
        let Some(added) = line.strip_prefix(b"+") else {
            continue;
        };
        if added.is_empty() || added.starts_with(b"++") {
            continue;
        }
        let line = decode(added);
        if is_changelog_date(&line) {
            continue;
        }
        changes.push(if line == CHANGE_SEPARATOR {
            String::new()
        } else {
            line.into_owned()
        });
    }
    Ok(())
}

fn is_changelog_date(line: &str) -> bool {
    let mut fields = line.split_ascii_whitespace();
    let Some("Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun") = fields.next() else {
        return false;
    };
    fields
        .next()
        .is_some_and(|month| matches!(month.as_bytes(), [b'A'..=b'Z', b'a'..=b'z', b'a'..=b'z']))
        && fields
            .next()
            .is_some_and(|day| matches!(day.as_bytes(), [b'0'..=b'9'] | [b'0'..=b'3', b'0'..=b'9']))
        && fields.next().is_some()
}

fn decode(raw: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(raw) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(raw.iter().copied().map(char::from).collect()),
    }
}

fn decode_diff(raw: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(raw) {
        return Cow::Borrowed(text);
    }
    let mut text = String::with_capacity(raw.len());
    for line in raw.split_inclusive(|&byte| byte == b'\n') {
        text.push_str(&decode(line));
    }
    Cow::Owned(text)
}

async fn edit(template: &str, footer: &str) -> Result<String> {
    let mut file = tempfile::Builder::new()
        .prefix("osc-editor")
        .suffix(".diff")
        .tempfile()?;
    let mut template_lines = template.lines();
    let mut draft = template_lines
        .by_ref()
        .take(TEMPLATE_LINES)
        .collect::<Vec<_>>()
        .join("\n");
    write!(draft, "\n{DELIMITER}\n")?;
    let remaining: Vec<_> = template_lines.collect();
    if !remaining.is_empty() {
        write!(draft, "{}\n\n", remaining.join("\n"))?;
    }
    draft.push_str(footer);
    file.write_all(draft.as_bytes())?;
    let path = file.into_temp_path();
    let mut input = BufReader::new(tokio::io::stdin());
    let mut answer = String::new();
    loop {
        crate::editor::edit(&path).await?;
        let edited = tokio::fs::read_to_string(&path).await?;
        let message = edited
            .split(DELIMITER)
            .next()
            .unwrap_or_default()
            .trim_end();
        let changed = edited != draft;
        if changed {
            backup(edited.as_bytes())?;
        }
        if changed && !message.is_empty() {
            return Ok(message.to_owned());
        }
        let reason = if message == template.trim_end() {
            "Default log message was not changed. Press 'c' to continue."
        } else {
            "Log message not specified"
        };
        loop {
            print!("{reason}\na)bort, c)ontinue, e)dit: ");
            io::stdout().flush()?;
            answer.clear();
            if input.read_line(&mut answer).await? == 0 {
                return Err(failure("aborted."));
            }
            match answer.trim_end_matches(['\r', '\n']) {
                "" | "a" | "A" => return Err(failure("aborted.")),
                "c" | "C" => return Ok(message.to_owned()),
                "e" | "E" => break,
                answer => println!("{answer} is not a valid option."),
            }
        }
        draft = edited;
    }
}

fn backup(message: &[u8]) -> Result<()> {
    let Some(cache) = env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| env::home_dir().map(|home| home.join(".cache")))
    else {
        return Ok(());
    };
    let dir = cache.join("osc/edited-messages");
    let mut mkdir = fs::DirBuilder::new();
    mkdir.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        mkdir.mode(0o700);
    }
    mkdir.create(&dir)?;
    let now = SystemTime::now();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && now
                .duration_since(entry.metadata()?.modified()?)
                .is_ok_and(|age| age > BACKUP_AGE)
        {
            fs::remove_file(entry.path())?;
        }
    }
    let mut saved = tempfile::Builder::new()
        .prefix("osc-edit-")
        .tempfile_in(dir)?;
    saved.write_all(message)?;
    let (_, path) = saved.keep()?;
    BACKUPS
        .lock()
        .expect("commit message backup lock poisoned")
        .push(path);
    Ok(())
}

pub(crate) fn report_backups() {
    let backups = BACKUPS.lock().expect("commit message backup lock poisoned");
    if !backups.is_empty() {
        println!(
            "\nIf you lost any edited commit messages due to an error, you may find them here:"
        );
        for path in backups.iter() {
            println!("  - {}", path.display());
        }
    }
}
