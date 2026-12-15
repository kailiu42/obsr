use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write as _};
use std::iter;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use tar::{Builder, EntryType, Header};

use super::archive::Package;

// Keep individual fields and their count bounded within the archive reader's
// cumulative .PKGINFO limit. Pacman's own database line limit is 512 KiB.
const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_FIELDS: usize = 16 * 1024;
const MAX_DIRECTORY_BYTES: usize = 255;
const FILES_TAG: &[u8] = b"%FILES%\n";
const NEWLINE: &[u8] = b"\n";

type Index = Builder<GzEncoder<BufWriter<File>>>;

pub(super) struct Indexes {
    db: Index,
    files: Index,
    names: HashSet<String>,
    desc: Vec<u8>,
}

impl Indexes {
    pub(super) fn create(db: &Path, files: &Path) -> Result<Self> {
        fn create_index(path: &Path) -> Result<Index> {
            let file =
                File::create_new(path).with_context(|| format!("creating {}", path.display()))?;
            Ok(Builder::new(GzEncoder::new(
                BufWriter::new(file),
                Compression::default(),
            )))
        }

        Ok(Self {
            db: create_index(db)?,
            files: create_index(files)?,
            names: HashSet::new(),
            desc: Vec::new(),
        })
    }

    pub(super) fn add(
        &mut self,
        filename: &str,
        package: &Package,
        signature: &[u8],
    ) -> Result<()> {
        let info = Info::parse(&package.info)?;
        // libalpm keys each architecture's package cache by name, not version.
        ensure!(
            self.names.insert(info.name.to_owned()),
            "duplicate Arch package name {:?}",
            info.name
        );

        self.desc.clear();
        section(&mut self.desc, "FILENAME", filename)?;
        section(&mut self.desc, "CSIZE", package.compressed_size)?;
        section(&mut self.desc, "MD5SUM", &package.md5)?;
        section(&mut self.desc, "SHA256SUM", &package.sha256)?;
        section(&mut self.desc, "PGPSIG", STANDARD.encode(signature))?;
        info.write(&mut self.desc)?;

        let mut path = std::path::PathBuf::from(format!("{}-{}", info.name, info.version));
        path.push("desc");
        let size = self.desc.len() as u64;
        append(&mut self.db, &path, size, self.desc.as_slice())?;
        append(&mut self.files, &path, size, self.desc.as_slice())?;

        path.set_file_name("files");
        let size = FILES_TAG.len()
            + NEWLINE.len()
            + package
                .files
                .iter()
                .map(|path| path.len() + NEWLINE.len())
                .sum::<usize>();
        let slices = iter::once(FILES_TAG)
            .chain(
                package
                    .files
                    .iter()
                    .flat_map(|path| [path.as_bytes(), NEWLINE]),
            )
            .chain(iter::once(NEWLINE));
        append(
            &mut self.files,
            &path,
            size as u64,
            SliceStream {
                slices,
                pending: &[],
            },
        )?;
        Ok(())
    }

    pub(super) fn finish(self) -> Result<()> {
        self.db.into_inner()?.finish()?.flush()?;
        self.files.into_inner()?.finish()?.flush()?;
        Ok(())
    }
}

fn append(index: &mut Index, path: &Path, size: u64, contents: impl Read) -> io::Result<()> {
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(size);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    index.append_data(&mut header, path, contents)
}

// Supply the file list as slices without building a second copy of its paths.
struct SliceStream<'a, I> {
    slices: I,
    pending: &'a [u8],
}

impl<'a, I: Iterator<Item = &'a [u8]>> Read for SliceStream<'a, I> {
    fn read(&mut self, mut out: &mut [u8]) -> io::Result<usize> {
        let capacity = out.len();
        while !out.is_empty() {
            if self.pending.is_empty() {
                let Some(next) = self.slices.next() else {
                    break;
                };
                self.pending = next;
            }
            let count = self.pending.read(out)?;
            out = &mut out[count..];
        }
        Ok(capacity - out.len())
    }
}

struct Info<'a> {
    name: &'a str,
    version: &'a str,
    fields: BTreeMap<&'static str, &'a str>,
    lists: BTreeMap<&'static str, Vec<&'a str>>,
}

impl<'a> Info<'a> {
    fn parse(text: &'a str) -> Result<Self> {
        let mut fields = BTreeMap::new();
        let mut lists: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (line_no, line) in text.lines().enumerate() {
            ensure!(line_no < MAX_FIELDS, "too many .PKGINFO lines");
            ensure!(
                line.len() <= MAX_LINE_BYTES && !line.chars().any(|c| c != '\t' && c.is_control()),
                "invalid .PKGINFO line {}",
                line_no + 1
            );
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("missing '=' in .PKGINFO line {}", line_no + 1))?;
            let (key, value) = (key.trim_ascii_end(), value.trim_ascii_start());
            ensure!(
                !key.is_empty()
                    && key.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || b"_-".contains(&b)),
                "invalid .PKGINFO key at line {}",
                line_no + 1
            );

            let tag = match key {
                "pkgname" => "NAME",
                "pkgbase" => "BASE",
                "pkgver" => "VERSION",
                "pkgdesc" => "DESC",
                "size" => "ISIZE",
                "url" => "URL",
                "arch" => "ARCH",
                "builddate" => "BUILDDATE",
                "packager" => "PACKAGER",
                _ => {
                    let tag = match key {
                        "group" => "GROUPS",
                        "license" => "LICENSE",
                        "replaces" => "REPLACES",
                        "depend" => "DEPENDS",
                        "conflict" => "CONFLICTS",
                        "provides" => "PROVIDES",
                        "optdepend" => "OPTDEPENDS",
                        "makedepend" => "MAKEDEPENDS",
                        "checkdepend" => "CHECKDEPENDS",
                        _ => continue,
                    };
                    ensure!(!value.is_empty(), "empty {key} in .PKGINFO");
                    lists.entry(tag).or_default().push(value);
                    continue;
                }
            };
            ensure!(
                fields.insert(tag, value).is_none(),
                "duplicate {key} in .PKGINFO"
            );
        }

        let name = fields
            .get("NAME")
            .copied()
            .context("missing pkgname in .PKGINFO")?;
        let version = fields
            .get("VERSION")
            .copied()
            .context("missing pkgver in .PKGINFO")?;
        let arch = fields.get("ARCH").context("missing arch in .PKGINFO")?;
        let size = fields.get("ISIZE").context("missing size in .PKGINFO")?;
        ensure!(valid_name(name), "invalid pkgname in .PKGINFO");
        ensure!(valid_version(version), "invalid pkgver in .PKGINFO");
        ensure!(
            name.len() + 1 + version.len() <= MAX_DIRECTORY_BYTES,
            "Arch package's name and version are too long for an index path"
        );
        ensure!(
            arch.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && arch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid arch in .PKGINFO"
        );
        ensure!(valid_number(size), "invalid size in .PKGINFO");
        if let Some(base) = fields.get("BASE").filter(|base| !base.is_empty()) {
            ensure!(valid_name(base), "invalid pkgbase in .PKGINFO");
        }
        if let Some(date) = fields.get("BUILDDATE") {
            ensure!(valid_number(date), "invalid builddate in .PKGINFO");
        }
        Ok(Self {
            name,
            version,
            fields,
            lists,
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> io::Result<()> {
        for (&tag, &value) in &self.fields {
            if !value.is_empty() {
                section(out, tag, value)?;
            }
        }
        for (&tag, values) in &self.lists {
            writeln!(out, "%{tag}%")?;
            for value in values {
                writeln!(out, "{value}")?;
            }
            out.push(b'\n');
        }
        Ok(())
    }
}

fn section(out: &mut Vec<u8>, tag: &str, value: impl std::fmt::Display) -> io::Result<()> {
    write!(out, "%{tag}%\n{value}\n\n")
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '.'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+_.@-".contains(&b))
}

fn valid_version(version: &str) -> bool {
    // libalpm splits <name>-<version>-<release> at the last two hyphens.
    let version = match version.split_once(':') {
        Some((epoch, version)) if digits(epoch) => version,
        Some(_) => return false,
        None => version,
    };
    let Some((version, release)) = version.split_once('-') else {
        return false;
    };
    !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"/\\:".contains(&b))
        && match release.split_once('.') {
            Some((major, minor)) => digits(major) && digits(minor),
            None => digits(release),
        }
}

fn digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn valid_number(value: &str) -> bool {
    digits(value) && value.parse::<i64>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ambiguous_and_unrepresentable_metadata() {
        let valid = "pkgname = tool\npkgver = 2:1.0-4.1\narch = any\nsize = 12\n";
        for malformed in [
            valid.replace("tool", "../tool"),
            valid.replace("tool", ".hidden"),
            valid.replace("2:1.0-4.1", "1.0"),
            valid.replace("2:1.0-4.1", "1.0-beta-4"),
            valid.replace("2:1.0-4.1", "epoch:1.0-4"),
            valid.replace("arch = any\n", ""),
            valid.replace("size = 12", "size = 9223372036854775808"),
            format!("{valid}pkgname = tool\n"),
            format!("{valid}\n%PGPSIG%\ninvalid\n"),
            format!("{valid}optdepend = tool: desc\0suffix\n"),
            format!("{valid}pkgdesc = {}\n", "x".repeat(MAX_LINE_BYTES)),
        ] {
            assert!(Info::parse(&malformed).is_err());
        }
    }
}
