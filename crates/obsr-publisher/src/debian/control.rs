//! Read Debian binary control metadata without extracting the package.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};

use anyhow::{Context, Result, bail, ensure};
use flate2::bufread::MultiGzDecoder;
use lzma_rust2::XzReader;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use super::Fields;

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_BYTES: usize = 60;
const TAR_BLOCK_BYTES: u64 = 512;
const MAX_MEMBERS: usize = 4096;
// Bound compressed work too: empty frames/blocks need not advance the tar reader's byte limit.
const MAX_COMPRESSED_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TAR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONTROL_BYTES: u64 = 1024 * 1024;
const MAX_LONG_NAME_BYTES: u64 = 4096;
const MAX_XZ_MEMORY_KIB: u32 = 64 * 1024;
const MAX_ZSTD_WINDOW_BYTES: u64 = 64 * 1024 * 1024;

/// Read the single binary control paragraph from an already opened package.
pub(crate) fn binary(file: File) -> Result<Fields> {
    let size = file.metadata()?.len();
    read_package(BufReader::new(file), size)
}

fn read_package(mut reader: impl BufRead + Seek, package_size: u64) -> Result<Fields> {
    let mut magic = [0; AR_MAGIC.len()];
    reader
        .read_exact(&mut magic)
        .context("reading Debian ar magic")?;
    ensure!(&magic == AR_MAGIC, "invalid Debian ar magic");

    let mut offset = AR_MAGIC.len() as u64;
    let mut control = None;
    let mut saw_data = false;
    for count in 0..MAX_MEMBERS {
        if offset == package_size {
            break;
        }
        let mut header = [0; AR_HEADER_BYTES];
        reader
            .read_exact(&mut header)
            .context("reading Debian ar member header")?;
        let (name, size) = ar_member(&header)?;
        let end = offset + AR_HEADER_BYTES as u64 + size;
        let next = end + size % 2;
        ensure!(next <= package_size, "truncated Debian ar member {name}");

        if count == 0 {
            ensure!(
                name == "debian-binary",
                "debian-binary must be the first ar member"
            );
            let read = check_version(reader.by_ref().take(size))?;
            if read != size {
                reader.seek(SeekFrom::Start(end))?;
            }
        } else if name.starts_with('_') {
            // Debian reserves these extensions to be skipped even before data.tar.
            reader.seek(SeekFrom::Start(end))?;
        } else if control.is_none() {
            ensure!(
                size <= MAX_COMPRESSED_BYTES,
                "compressed control archive exceeds 32 MiB"
            );
            let mut member = reader.by_ref().take(size);
            let fields = read_control_archive(name, &mut member)
                .with_context(|| format!("reading {name}"))?;
            ensure!(member.limit() == 0, "truncated Debian ar member {name}");
            control = Some(fields);
        } else {
            let is_data = matches!(
                name,
                "data.tar"
                    | "data.tar.gz"
                    | "data.tar.xz"
                    | "data.tar.zst"
                    | "data.tar.bz2"
                    | "data.tar.lzma"
            );
            if saw_data {
                ensure!(
                    !is_data && name != "debian-binary" && !name.starts_with("control.tar"),
                    "duplicate Debian ar member {name}"
                );
            } else {
                ensure!(
                    is_data && size > 0,
                    "expected data.tar after control archive; found {name}"
                );
                saw_data = true;
            }
            // Indexing needs the control archive, not the package payload.
            reader.seek(SeekFrom::Start(end))?;
        }

        if size % 2 != 0 {
            let mut pad = [0];
            reader
                .read_exact(&mut pad)
                .context("reading Debian ar member padding")?;
            ensure!(pad == *b"\n", "invalid Debian ar padding after {name}");
        }
        offset = next;
    }

    ensure!(
        offset == package_size,
        "Debian ar archive exceeds {MAX_MEMBERS} members"
    );
    let fields = control.context("missing Debian control archive")?;
    ensure!(saw_data, "missing Debian data archive");
    Ok(fields)
}

fn ar_member(header: &[u8; AR_HEADER_BYTES]) -> Result<(&str, u64)> {
    ensure!(&header[58..] == b"`\n", "invalid Debian ar member trailer");
    let name = str::from_utf8(&header[..16])?.trim_end_matches(' ');
    let name = name.strip_suffix('/').unwrap_or(name);
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\'))
            && !matches!(name, "." | ".."),
        "invalid Debian ar member name"
    );
    let size = str::from_utf8(&header[48..58])?.trim_matches(' ');
    ensure!(
        !size.is_empty() && size.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid Debian ar member size"
    );
    Ok((name, size.parse()?))
}

fn check_version(mut reader: io::Take<impl Read>) -> Result<u64> {
    // Only the first line defines the format; later lines are reserved for future versions.
    let mut bytes = [0; 64];
    let len = reader.limit().min(bytes.len() as u64) as usize;
    let bytes = &mut bytes[..len];
    reader
        .read_exact(bytes)
        .context("reading debian-binary version")?;
    let eol = bytes
        .iter()
        .position(|&byte| byte == b'\n')
        .context("missing debian-binary version line")?;
    let minor = bytes[..eol]
        .strip_prefix(b"2.")
        .context("unsupported Debian binary format version")?;
    ensure!(
        !minor.is_empty() && minor.iter().all(u8::is_ascii_digit),
        "invalid Debian binary format version"
    );
    Ok(len as u64)
}

fn read_control_archive(name: &str, reader: impl BufRead) -> Result<Fields> {
    match name {
        "control.tar" => read_tar(reader),
        "control.tar.gz" => read_tar(MultiGzDecoder::new(reader)),
        "control.tar.xz" => read_tar(XzReader::new_mem_limit(reader, true, MAX_XZ_MEMORY_KIB)),
        "control.tar.zst" => read_tar(Zstd::new(reader)),
        _ => bail!("expected a supported control archive; found {name}"),
    }
}

fn read_tar(reader: impl Read) -> Result<Fields> {
    // Read one byte past the limit to distinguish an exact fit from hidden trailing data.
    let mut archive = tar::Archive::new(reader.take(MAX_TAR_BYTES + 1));
    let mut control = None;
    let mut long_name = None;
    let mut end_of_members = 0;
    // Count and size extension headers too; cooked entries can hide them and allocate their payloads.
    for (index, entry) in archive.entries()?.raw(true).enumerate() {
        ensure!(
            index < MAX_MEMBERS,
            "control tar exceeds {MAX_MEMBERS} members"
        );
        let mut entry = entry.context("reading control tar member")?;
        let size = entry.size();
        ensure!(size <= MAX_TAR_BYTES, "control tar exceeds 16 MiB");
        end_of_members = entry.raw_file_position() + size.next_multiple_of(TAR_BLOCK_BYTES);
        ensure!(
            end_of_members <= MAX_TAR_BYTES,
            "control tar exceeds 16 MiB"
        );

        let header = entry.header();
        // dpkg uses the ustar prefix when the six-byte magic matches. Reject a malformed
        // ustar version rather than having the two readers resolve different paths.
        ensure!(
            &header.as_bytes()[257..263] != b"ustar\0" || header.as_ustar().is_some(),
            "invalid ustar version in control tar"
        );
        let kind = header.entry_type();
        if kind.is_gnu_longname() {
            ensure!(
                long_name.is_none(),
                "nested GNU long-name headers in control tar"
            );
            ensure!(
                size > 0 && size <= MAX_LONG_NAME_BYTES,
                "invalid GNU long name size in control tar"
            );
            let mut name = vec![0; size as usize];
            entry
                .read_exact(&mut name)
                .context("reading control tar long name")?;
            if name.last() == Some(&0) {
                name.pop();
            }
            long_name = Some(name);
            continue;
        }

        let long_name = long_name.take();
        let raw_path = entry.path_bytes();
        let path = long_name.as_deref().unwrap_or(&raw_path);
        // Old tar also represents directories as regular headers with a trailing slash.
        let directory = kind.is_dir() || (kind.is_file() && path.ends_with(b"/"));
        ensure!(
            (directory && size == 0) || (!directory && kind.is_file()),
            "unsupported control tar member type or size"
        );
        let path = checked_path(path, directory)?;
        ensure!(
            !path.starts_with(b"control/"),
            "invalid member beneath control file"
        );
        if path == b"control" {
            ensure!(
                !directory,
                "control tar control member is not a regular file"
            );
            ensure!(control.is_none(), "duplicate control file in control tar");
            ensure!(size <= MAX_CONTROL_BYTES, "control file exceeds 1 MiB");
            let mut bytes = vec![0; size as usize];
            entry
                .read_exact(&mut bytes)
                .context("reading control file")?;
            control = Some(super::parse(&bytes).context("parsing binary control paragraph")?);
        }
    }
    ensure!(
        long_name.is_none(),
        "dangling GNU long-name header in control tar"
    );

    let mut reader = archive.into_inner();
    // tar's iterator stops both on EOF and on the first zero block. Require two full
    // zero blocks, then drain zero-only padding to validate the compression trailer.
    let consumed = MAX_TAR_BYTES + 1 - reader.limit();
    ensure!(
        consumed == end_of_members + TAR_BLOCK_BYTES,
        "missing control tar terminator"
    );
    let mut second_block = [0; TAR_BLOCK_BYTES as usize];
    reader
        .read_exact(&mut second_block)
        .context("reading second control tar terminator block")?;
    ensure!(
        second_block.iter().all(|&byte| byte == 0),
        "invalid control tar terminator"
    );
    let mut buffer = [0; 8192];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        ensure!(reader.limit() > 0, "control tar exceeds 16 MiB");
        ensure!(
            buffer[..n].iter().all(|&byte| byte == 0),
            "nonzero data after control tar terminator"
        );
    }
    let total = MAX_TAR_BYTES + 1 - reader.limit();
    ensure!(total <= MAX_TAR_BYTES, "control tar exceeds 16 MiB");
    ensure!(
        total.is_multiple_of(TAR_BLOCK_BYTES),
        "partial control tar record"
    );
    control.context("missing control file in control tar")
}

fn checked_path(mut path: &[u8], directory: bool) -> Result<&[u8]> {
    let original = path;
    while let Some(rest) = path.strip_prefix(b"./") {
        path = rest;
    }
    if directory {
        if path == b"." || (path.is_empty() && !original.is_empty()) {
            return Ok(b".");
        }
        path = path.strip_suffix(b"/").unwrap_or(path);
    }
    ensure!(
        !path
            .iter()
            .any(|&byte| byte.is_ascii_control() || byte == b'\\')
            && path
                .split(|&byte| byte == b'/')
                .all(|part| !matches!(part, b"" | b"." | b"..")),
        "unsafe path in control tar"
    );
    Ok(path)
}

struct Zstd<R> {
    source: R,
    decoder: FrameDecoder,
    frame_bytes: u64,
}

impl<R> Zstd<R> {
    fn new(source: R) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(MAX_ZSTD_WINDOW_BYTES);
        Self {
            source,
            decoder,
            frame_bytes: 0,
        }
    }
}

impl<R: BufRead> Read for Zstd<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.decoder.can_collect() != 0 {
                let n = self.decoder.read(buf)?;
                self.frame_bytes += n as u64;
                return Ok(n);
            }
            if !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(io::Error::other)?;
                continue;
            }

            let content_size = self.decoder.content_size();
            if content_size != 0 && content_size != self.frame_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incorrect Zstd frame content size",
                ));
            }
            if let Some(expected) = self.decoder.get_checksum_from_data()
                && self.decoder.get_calculated_checksum() != Some(expected)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incorrect Zstd frame checksum",
                ));
            }
            if self.source.fill_buf()?.is_empty() {
                return Ok(0);
            }
            match self.decoder.reset(&mut self.source) {
                Ok(()) => {
                    if self.decoder.content_size() > MAX_TAR_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Zstd control archive exceeds 16 MiB",
                        ));
                    }
                    self.frame_bytes = 0;
                }
                Err(FrameDecoderError::ReadFrameHeaderError(ReadFrameHeaderError::SkipFrame {
                    length,
                    ..
                })) => {
                    let mut frame = self.source.by_ref().take(u64::from(length));
                    io::copy(&mut frame, &mut io::sink())?;
                    if frame.limit() != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated Zstd skippable frame",
                        ));
                    }
                }
                Err(error) => return Err(io::Error::other(error)),
            }
        }
    }
}

#[cfg(test)]
mod tests;
