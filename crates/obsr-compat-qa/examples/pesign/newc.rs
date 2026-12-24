use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::ops::Bound::{Included, Unbounded};
use std::str;

use anyhow::{Context, Result, ensure};

const HEADER_LEN: usize = 110;
const MAX_NAME_LEN: usize = 4096;
const MAX_ENTRIES: usize = 32_768;
const MAX_PATH_BYTES: usize = 16 << 20;
const MAX_PAYLOAD_BYTES: u64 = 4 << 30;
const MAX_TRAILING_PADDING: usize = 64 << 10;

pub(super) struct Archive<R> {
    input: R,
    names: BTreeSet<String>,
    path_bytes: usize,
    payload_bytes: u64,
    max_member_size: u64,
}

pub(super) struct Member {
    pub(super) name: String,
    pub(super) size: u64,
}

impl<R: Read> Archive<R> {
    pub(super) fn new(input: R, max_member_size: u64) -> Self {
        Self {
            input,
            names: BTreeSet::new(),
            path_bytes: 0,
            payload_bytes: 0,
            max_member_size,
        }
    }

    pub(super) fn next(&mut self) -> Result<Option<Member>> {
        let mut header = [0; HEADER_LEN];
        self.input
            .read_exact(&mut header)
            .context("missing or truncated newc header/trailer")?;
        ensure!(&header[..6] == b"070701", "expected uncompressed newc");
        let mut fields = [0; 13];
        for (field, raw) in fields.iter_mut().zip(header[6..].as_chunks::<8>().0) {
            ensure!(raw.iter().all(u8::is_ascii_hexdigit), "invalid newc number");
            *field = u32::from_str_radix(str::from_utf8(raw)?, 16)?;
        }
        let [_, mode, _, _, links, _, size, _, _, _, _, name_len, check] = fields;
        let name_len = name_len as usize;
        ensure!(
            (2..=MAX_NAME_LEN).contains(&name_len),
            "invalid newc name length"
        );
        ensure!(check == 0, "unexpected newc checksum");
        let mut raw_name = [0; MAX_NAME_LEN];
        let raw_name = &mut raw_name[..name_len];
        self.input
            .read_exact(raw_name)
            .context("truncated newc name")?;
        let name = str::from_utf8(
            raw_name
                .strip_suffix(b"\0")
                .context("unterminated newc name")?,
        )
        .context("newc name is not UTF-8")?;
        self.padding(pad4((HEADER_LEN + name_len) as u64))?;
        if name == "TRAILER!!!" {
            ensure!(size == 0, "newc trailer has a payload");
            self.finish()?;
            return Ok(None);
        }

        let name = normalize(name)?;
        ensure!(mode & 0o170000 == 0o100000, "{name}: not a regular file");
        ensure!(links == 1, "{name}: expected a single-link regular file");
        let size = u64::from(size);
        ensure!(
            size <= self.max_member_size,
            "{name}: member exceeds size limit"
        );
        self.payload_bytes += size;
        ensure!(
            self.payload_bytes <= MAX_PAYLOAD_BYTES,
            "newc payload limit exceeded"
        );
        self.record_name(name)?;
        Ok(Some(Member {
            name: name.to_owned(),
            size,
        }))
    }

    pub(super) fn copy_body(&mut self, member: &Member, dest: &mut impl Write) -> Result<()> {
        let copied = io::copy(&mut (&mut self.input).take(member.size), dest)
            .with_context(|| format!("copy newc member {}", member.name))?;
        ensure!(
            copied == member.size,
            "{}: truncated newc member",
            member.name
        );
        self.padding(pad4(member.size))
    }

    fn record_name(&mut self, name: &str) -> Result<()> {
        ensure!(self.names.len() < MAX_ENTRIES, "newc member limit exceeded");
        self.path_bytes += name.len();
        ensure!(
            self.path_bytes <= MAX_PATH_BYTES,
            "newc path budget exceeded"
        );
        ensure!(!self.names.contains(name), "{name}: duplicate newc path");
        let descendant_prefix = format!("{name}/");
        ensure!(
            !name
                .match_indices('/')
                .any(|(pos, _)| self.names.contains(&name[..pos]))
                && !self
                    .names
                    .range::<str, _>((Included(descendant_prefix.as_str()), Unbounded))
                    .next()
                    .is_some_and(|other| other.starts_with(&descendant_prefix)),
            "{name}: regular file conflicts with a parent directory"
        );
        self.names.insert(name.to_owned());
        Ok(())
    }

    fn padding(&mut self, len: usize) -> Result<()> {
        let mut bytes = [0; 3];
        let bytes = &mut bytes[..len];
        self.input
            .read_exact(bytes)
            .context("truncated newc padding")?;
        ensure!(bytes.iter().all(|&byte| byte == 0), "nonzero newc padding");
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        ensure!(!self.names.is_empty(), "empty pesign archive");
        let mut total = 0;
        let mut bytes = [0; 4096];
        loop {
            let len = self
                .input
                .read(&mut bytes)
                .context("read newc block padding")?;
            if len == 0 {
                return Ok(());
            }
            total += len;
            ensure!(
                total <= MAX_TRAILING_PADDING && bytes[..len].iter().all(|&byte| byte == 0),
                "invalid data after newc trailer"
            );
        }
    }
}

fn pad4(len: u64) -> usize {
    ((4 - len % 4) % 4) as usize
}

fn normalize(name: &str) -> Result<&str> {
    let name = name.strip_prefix("./").unwrap_or(name);
    // One leading "./" is conventional. Everything after it must already be canonical.
    ensure!(
        name != "TRAILER!!!"
            && !name.contains('\\')
            && !name.chars().any(char::is_control)
            && name.split('/').count() <= 32
            && name
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..") && part.len() <= 255),
        "unsafe newc path {name:?}"
    );
    Ok(name)
}
