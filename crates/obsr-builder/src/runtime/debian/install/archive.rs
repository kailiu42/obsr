// SPDX-License-Identifier: GPL-2.0-or-later

use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};

use anyhow::{Context as _, Result, bail, ensure};

use crate::runtime::archive::Expanded;

const CONTROL_LIMIT: u64 = 4 * 1024 * 1024;
const CONTROL_FILE_LIMIT: u64 = 1024 * 1024;
const WINDOW: usize = 64 * 1024 * 1024;
const MAX_OPTIONAL_MEMBERS: u32 = 32;

pub(super) struct Deb {
    control: Member,
    data: Member,
}

struct Member {
    offset: u64,
    size: u64,
    compression: Compression,
}

enum Compression {
    None,
    Gzip,
    Xz,
    Zstd,
    Bzip2,
    Lzma,
}

impl Deb {
    pub(super) fn open(file: &mut (impl Read + Seek)) -> Result<Self> {
        let length = file.seek(SeekFrom::End(0))?;
        file.rewind()?;
        read_magic(file)?;

        let mut header = [0; 60];
        let (name, marker) = read_member(file, length, &mut header)?;
        read_version(file, name, marker.size)?;
        file.seek(SeekFrom::Start(marker.end()))?;

        let control = required_member(file, length, "control.tar")?;
        let data = required_member(file, length, "data.tar")?;
        Ok(Self { control, data })
    }

    pub(super) fn control(&self, file: &mut (impl Read + Seek)) -> Result<String> {
        ensure!(
            self.control.size <= CONTROL_LIMIT,
            "compressed Debian control archive exceeds limit"
        );
        let input = self.control.decode(file)?;
        // One extra byte distinguishes a valid archive exactly at the limit from
        // an oversized stream. Drain the remainder after tar's EOF marker.
        let mut archive = tar::Archive::new(input.take(CONTROL_LIMIT + 1));
        let mut control = None;
        for entry in archive.entries()? {
            let mut entry = entry?;
            if !matches!(entry.path_bytes().as_ref(), b"control" | b"./control") {
                continue;
            }
            ensure!(control.is_none(), "duplicate Debian control file");
            ensure!(
                entry.header().entry_type().is_file() && entry.size() <= CONTROL_FILE_LIMIT,
                "invalid Debian control file"
            );
            let mut text = String::new();
            entry.read_to_string(&mut text)?;
            ensure!(
                text.len() as u64 == entry.size(),
                "truncated Debian control file"
            );
            control = Some(text);
        }
        let mut remainder = archive.into_inner();
        io::copy(&mut remainder, &mut io::sink())?;
        ensure!(
            remainder.limit() != 0,
            "Debian control archive exceeds limit"
        );
        control.context("missing Debian control file")
    }

    pub(super) fn payload<'a>(&self, file: impl Read + Seek + 'a) -> Result<Box<dyn Read + 'a>> {
        self.data.decode(file)
    }
}

/// Streams the two required tar archives without seeking or storing a package.
pub(crate) fn visit_deb(
    input: &mut io::Take<impl BufRead>,
    window: usize,
    mut visit: impl FnMut(bool, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    read_magic(input)?;
    let mut header = [0; 60];
    input.read_exact(&mut header)?;
    let (name, size) = parse_member(&header, input.limit())?;
    read_version(input, name, size)?;

    for (control, stem) in [(true, "control.tar"), (false, "data.tar")] {
        let mut found = false;
        for _ in 0..MAX_OPTIONAL_MEMBERS {
            input.read_exact(&mut header)?;
            let (name, size) = parse_member(&header, input.limit())?;
            let mut member = (&mut *input).take(size);
            if name.starts_with('_') {
                io::copy(&mut member, &mut io::sink())?;
            } else {
                let compression = member_compression(name, stem)?;
                ensure!(
                    !control || size <= CONTROL_LIMIT,
                    "compressed Debian control archive exceeds limit"
                );
                let mut decoded = compression.decode(&mut member, window)?;
                if control {
                    let mut remaining = CONTROL_LIMIT;
                    visit(
                        true,
                        &mut Expanded {
                            input: decoded,
                            remaining: &mut remaining,
                        },
                    )?;
                } else {
                    visit(false, &mut decoded)?;
                }
                found = true;
            }
            ensure!(
                member.limit() == 0,
                "trailing or truncated Debian ar member"
            );
            read_padding(input, size)?;
            if found {
                break;
            }
        }
        ensure!(found, "too many optional Debian ar members before {stem}");
    }
    for _ in 0..MAX_OPTIONAL_MEMBERS {
        if input.limit() == 0 {
            return Ok(());
        }
        input.read_exact(&mut header)?;
        let (name, size) = parse_member(&header, input.limit())?;
        ensure!(
            name.starts_with('_'),
            "unexpected trailing Debian ar member"
        );
        let mut member = (&mut *input).take(size);
        ensure!(
            io::copy(&mut member, &mut io::sink())? == size,
            "truncated Debian ar member"
        );
        read_padding(input, size)?;
    }
    ensure!(input.limit() == 0, "too many trailing Debian ar members");
    Ok(())
}

fn read_magic(input: &mut impl Read) -> Result<()> {
    let mut magic = [0; 8];
    input.read_exact(&mut magic)?;
    ensure!(&magic == b"!<arch>\n", "invalid Debian ar signature");
    Ok(())
}

fn read_version(input: &mut impl Read, name: &str, size: u64) -> Result<()> {
    let mut version = [0; 4];
    ensure!(
        name == "debian-binary" && size == version.len() as u64,
        "missing Debian archive version marker"
    );
    input.read_exact(&mut version)?;
    ensure!(&version == b"2.0\n", "unsupported Debian archive version");
    Ok(())
}

fn read_padding(input: &mut impl Read, size: u64) -> Result<()> {
    if !size.is_multiple_of(2) {
        let mut padding = [0];
        input.read_exact(&mut padding)?;
        ensure!(padding == *b"\n", "invalid Debian ar padding");
    }
    Ok(())
}

fn required_member(file: &mut (impl Read + Seek), length: u64, stem: &str) -> Result<Member> {
    // deb(5) permits underscore-prefixed optional members before the control
    // and data members, without changing their relative order.
    let mut header = [0; 60];
    for _ in 0..MAX_OPTIONAL_MEMBERS {
        let (name, mut member) = read_member(file, length, &mut header)?;
        file.seek(SeekFrom::Start(member.end()))?;
        if name.starts_with('_') {
            continue;
        }
        member.compression = member_compression(name, stem)?;
        return Ok(member);
    }
    bail!("too many optional Debian ar members before {stem}");
}

fn member_compression(name: &str, stem: &str) -> Result<Compression> {
    let suffix = name
        .strip_prefix(stem)
        .with_context(|| format!("expected {stem} Debian ar member"))?;
    Ok(match suffix {
        "" => Compression::None,
        ".gz" => Compression::Gzip,
        ".xz" => Compression::Xz,
        ".zst" => Compression::Zstd,
        ".bz2" if stem == "data.tar" => Compression::Bzip2,
        ".lzma" if stem == "data.tar" => Compression::Lzma,
        _ => bail!("unsupported Debian ar member {name:?}"),
    })
}

// A deb uses the common ar format and requires only short, inline member names.
fn read_member<'a>(
    file: &mut (impl Read + Seek),
    length: u64,
    header: &'a mut [u8; 60],
) -> Result<(&'a str, Member)> {
    file.read_exact(header)?;
    let offset = file.stream_position()?;
    let (name, size) = parse_member(header, length.saturating_sub(offset))?;
    Ok((
        name,
        Member {
            offset,
            size,
            compression: Compression::None,
        },
    ))
}

fn parse_member(header: &[u8; 60], remaining: u64) -> Result<(&str, u64)> {
    ensure!(&header[58..] == b"`\n", "invalid Debian ar member header");
    let name = std::str::from_utf8(&header[..16])?.trim_end_matches(' ');
    let name = name.strip_suffix('/').unwrap_or(name);
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'/'),
        "invalid Debian ar member name"
    );
    let size = std::str::from_utf8(&header[48..58])?.trim();
    ensure!(
        !size.is_empty() && size.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid Debian ar member size"
    );
    let size: u64 = size.parse()?;
    ensure!(size + size % 2 <= remaining, "truncated Debian ar member");
    Ok((name, size))
}

impl Member {
    fn end(&self) -> u64 {
        self.offset + self.size + self.size % 2
    }

    fn decode<'a>(&self, mut file: impl Read + Seek + 'a) -> Result<Box<dyn Read + 'a>> {
        file.seek(SeekFrom::Start(self.offset))?;
        self.compression
            .decode(BufReader::new(file.take(self.size)), WINDOW)
    }
}

impl Compression {
    fn decode<'a>(&self, input: impl BufRead + 'a, window: usize) -> Result<Box<dyn Read + 'a>> {
        Ok(match self {
            Self::None => Box::new(input),
            Self::Gzip => Box::new(flate2::bufread::GzDecoder::new(input)),
            Self::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(
                input,
                false,
                (window / 1024) as u32,
            )),
            Self::Zstd => Box::new(
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(input, window as u64)?,
            ),
            Self::Bzip2 => Box::new(bzip2::bufread::BzDecoder::new(input)),
            Self::Lzma => Box::new(lzma_rust2::LzmaReader::new_mem_limit(
                input,
                (window / 1024) as u32,
                None,
            )?),
        })
    }
}
