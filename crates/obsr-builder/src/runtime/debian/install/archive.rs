// SPDX-License-Identifier: GPL-2.0-or-later

use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};

use anyhow::{Context as _, Result, bail, ensure};

const CONTROL_LIMIT: u64 = 4 * 1024 * 1024;
const CONTROL_FILE_LIMIT: u64 = 1024 * 1024;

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
        let mut magic = [0; 8];
        file.read_exact(&mut magic)?;
        ensure!(&magic == b"!<arch>\n", "invalid Debian ar signature");

        let mut header = [0; 60];
        let (name, marker) = read_member(file, length, &mut header)?;
        let mut version = [0; 4];
        ensure!(
            name == "debian-binary" && marker.size == version.len() as u64,
            "missing Debian archive version marker"
        );
        file.seek(SeekFrom::Start(marker.offset))?;
        file.read_exact(&mut version)?;
        ensure!(&version == b"2.0\n", "unsupported Debian archive version");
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

fn required_member(file: &mut (impl Read + Seek), length: u64, stem: &str) -> Result<Member> {
    // deb(5) permits underscore-prefixed optional members before the control
    // and data members, without changing their relative order.
    let mut header = [0; 60];
    for _ in 0..32 {
        let (name, mut member) = read_member(file, length, &mut header)?;
        file.seek(SeekFrom::Start(member.end()))?;
        if name.starts_with('_') {
            continue;
        }
        let suffix = name
            .strip_prefix(stem)
            .with_context(|| format!("expected {stem} Debian ar member"))?;
        member.compression = match suffix {
            "" => Compression::None,
            ".gz" => Compression::Gzip,
            ".xz" => Compression::Xz,
            ".zst" => Compression::Zstd,
            ".bz2" if stem == "data.tar" => Compression::Bzip2,
            ".lzma" if stem == "data.tar" => Compression::Lzma,
            _ => bail!("unsupported Debian ar member {name:?}"),
        };
        return Ok(member);
    }
    bail!("too many optional Debian ar members before {stem}");
}

// A deb uses the common ar format and requires only short, inline member names.
fn read_member<'a>(
    file: &mut (impl Read + Seek),
    length: u64,
    header: &'a mut [u8; 60],
) -> Result<(&'a str, Member)> {
    file.read_exact(header)?;
    ensure!(&header[58..] == b"`\n", "invalid Debian ar member header");
    let name = std::str::from_utf8(&header[..16])?
        .trim_end_matches(' ')
        .trim_end_matches('/');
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
    let offset = file.stream_position()?;
    ensure!(
        size + size % 2 <= length.saturating_sub(offset),
        "truncated Debian ar member"
    );
    Ok((
        name,
        Member {
            offset,
            size,
            compression: Compression::None,
        },
    ))
}

impl Member {
    fn end(&self) -> u64 {
        self.offset + self.size + self.size % 2
    }

    fn decode<'a>(&self, mut file: impl Read + Seek + 'a) -> Result<Box<dyn Read + 'a>> {
        file.seek(SeekFrom::Start(self.offset))?;
        self.compression
            .decode(BufReader::new(file.take(self.size)))
    }
}

impl Compression {
    fn decode<'a>(&self, input: impl BufRead + 'a) -> Result<Box<dyn Read + 'a>> {
        Ok(match self {
            Self::None => Box::new(input),
            Self::Gzip => Box::new(flate2::bufread::GzDecoder::new(input)),
            Self::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(input, false, 64 * 1024)),
            Self::Zstd => Box::new(
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                    input,
                    64 * 1024 * 1024,
                )?,
            ),
            Self::Bzip2 => Box::new(bzip2::bufread::BzDecoder::new(input)),
            Self::Lzma => Box::new(lzma_rust2::LzmaReader::new_mem_limit(
                input,
                64 * 1024,
                None,
            )?),
        })
    }
}
