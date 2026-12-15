//! Stream the immutable input files and the separate, read-only `.old` hints.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt as _, stream};
use obsr_db::source::revisions::TreeEntry;
use obsr_filestore::{ObjectStream, Volume};
use obsr_model::types::{FileName, Md5, PackageName};
use obsr_storage_client::server::response::ApiError;

use super::{bad_request, is_generated};
use crate::srcstore::routes::blob_path;

const HEADER_SIZE: usize = 110;
const TRAILER: &[u8] = b"07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000b00000000TRAILER!!!\0\0\0\0";
const ZEROES: &[u8] = &[0; 3];

struct Member {
    name: FileName,
    md5: Md5,
    size: u64,
    old: bool,
}

pub(super) fn response(
    volume: Volume,
    package: PackageName,
    current: Vec<TreeEntry>,
    old: Vec<TreeEntry>,
) -> Result<Response, ApiError> {
    let mut members = Vec::with_capacity(current.len());
    let mut hints = BTreeMap::new();
    for entry in current {
        if let TreeEntry::File {
            name, md5, size, ..
        } = entry
        {
            if name.as_str() == "TRAILER!!!" {
                return Err(bad_request("source filename is reserved by newc"));
            }
            if name.as_str().starts_with("_service:") {
                hints.insert(name, (md5, size));
            } else if !is_generated(name.as_str()) {
                members.push(Member {
                    name,
                    md5,
                    size,
                    old: false,
                });
            }
        }
    }
    // A previous run's published result supersedes any imported old output
    // with the same name in the committed sources.
    for entry in old {
        if let TreeEntry::File {
            name, md5, size, ..
        } = entry
            && name.as_str().starts_with("_service:")
        {
            hints.insert(name, (md5, size));
        }
    }
    members.extend(hints.into_iter().map(|(name, (md5, size))| Member {
        name,
        md5,
        size,
        old: true,
    }));
    let archive = Archive {
        volume,
        package,
        members: members.into_iter(),
        current: None,
        padding: 0,
        finished: false,
    };
    let body = stream::try_unfold(archive, |mut archive| async move {
        Ok::<_, io::Error>(archive.next().await?.map(|bytes| (bytes, archive)))
    });
    Ok((
        [(header::CONTENT_TYPE, "application/x-cpio")],
        Body::from_stream(body),
    )
        .into_response())
}

struct Archive {
    volume: Volume,
    package: PackageName,
    members: std::vec::IntoIter<Member>,
    current: Option<(ObjectStream, u64)>,
    padding: usize,
    finished: bool,
}

impl Archive {
    async fn next(&mut self) -> io::Result<Option<Bytes>> {
        if let Some((stream, remaining)) = &mut self.current {
            let chunk = stream.next().await.transpose()?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "source archive member was truncated",
                )
            })?;
            *remaining -= chunk.len() as u64;
            if *remaining == 0 {
                self.current = None;
            }
            return Ok(Some(chunk));
        }
        let pad = std::mem::take(&mut self.padding);
        if pad != 0 {
            return Ok(Some(Bytes::from_static(&ZEROES[..pad])));
        }
        if let Some(member) = self.members.next() {
            let path = blob_path(&self.package, &member.md5, &member.name)
                .map_err(|_| io::Error::other("invalid source archive object path"))?;
            let reader = self
                .volume
                .open_object(&path)
                .await
                .map_err(io::Error::other)?;
            if reader.len() != member.size {
                return Err(io::Error::other("source archive member length changed"));
            }
            let prefix = if member.old { ".old/" } else { "" };
            let bytes = member_header(prefix, member.name.as_str(), member.size, reader.mtime());
            if member.size != 0 {
                self.current = Some((
                    reader
                        .range(0, member.size)
                        .await
                        .map_err(io::Error::other)?,
                    member.size,
                ));
                self.padding = padding(member.size);
            }
            return Ok(Some(bytes));
        }
        if std::mem::replace(&mut self.finished, true) {
            return Ok(None);
        }
        Ok(Some(Bytes::from_static(TRAILER)))
    }
}

fn member_header(prefix: &str, name: &str, len: u64, mtime: SystemTime) -> Bytes {
    let seconds = match mtime.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_secs() as u32,
        Err(before) => {
            let elapsed = before.duration();
            (elapsed.as_secs() as u32)
                .wrapping_add(u32::from(elapsed.subsec_nanos() != 0))
                .wrapping_neg()
        }
    };
    // OBS uses the device fields for the full size when the size field reaches its sentinel.
    let (size, high, low) = if len >= u64::from(u32::MAX) {
        (u32::MAX, (len >> 32) as u32, len as u32)
    } else {
        (len as u32, 0, 0)
    };
    let name_size = prefix.len() + name.len() + 1;
    let unpadded = HEADER_SIZE + name_size;
    let pad = padding(unpadded as u64);
    let mut header = String::with_capacity(unpadded + pad);
    // A regular file (0644), owned by uid/gid zero, with one link.
    write!(
        header,
        "07070100000000000081a4000000000000000000000001{seconds:08x}{size:08x}0000000000000000{high:08x}{low:08x}{name_size:08x}00000000{prefix}{name}\0",
    )
    .expect("formatting an archive header into a String");
    header.push_str(&"\0\0\0"[..pad]);
    Bytes::from(header)
}

fn padding(size: u64) -> usize {
    (size.wrapping_neg() & 3) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_filestore::{VolumeIdentity, VolumeOptions};

    #[tokio::test]
    async fn generated_members_are_only_emitted_under_old() {
        let root = tempfile::tempdir().expect("temporary source volume");
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("source", "service-cpio-test"),
            VolumeOptions::default(),
        )
        .await
        .expect("open source volume");
        let package = "pkg".parse().expect("valid package");
        let dir = crate::srcstore::routes::package_dir(&package).expect("source package path");
        let name: FileName = "_service:set_version:version"
            .parse()
            .expect("generated name");
        let mut writer = volume.writer().await.expect("stage generated object");
        writer.write_chunk(b"7").await.expect("write version");
        let info = writer.info();
        writer
            .commit_content_addressed(&dir, name.as_str())
            .await
            .expect("publish version");
        let generated = TreeEntry::File {
            name,
            md5: crate::srcstore::routes::lower_hex(&info.md5)
                .try_into()
                .expect("computed MD5"),
            sha256: crate::srcstore::routes::lower_hex(&info.sha256)
                .try_into()
                .expect("computed SHA"),
            size: 1,
        };
        let mut chunks = response(volume, package, vec![], vec![generated])
            .expect("build archive")
            .into_body()
            .into_data_stream();
        let header = chunks
            .next()
            .await
            .expect("old member header")
            .expect("header bytes");
        assert_eq!(&header[110..], b".old/_service:set_version:version\0");
        assert_eq!(
            &chunks
                .next()
                .await
                .expect("member data")
                .expect("read file")[..],
            b"7"
        );
        assert_eq!(
            &chunks
                .next()
                .await
                .expect("file padding")
                .expect("padding bytes")[..],
            b"\0\0\0"
        );
        assert_eq!(
            &chunks
                .next()
                .await
                .expect("trailer")
                .expect("trailer bytes")[..],
            TRAILER
        );
        assert!(chunks.next().await.is_none());
    }
}
