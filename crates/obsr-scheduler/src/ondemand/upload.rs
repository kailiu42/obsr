//! In-memory reader for buildinfo recipe uploads.

use std::collections::BTreeMap;
use std::fmt::Display;

use obsr_buildrecipe::{prjconf::RepositoryFormat, recipe::RecipeType};
use obsr_model::{types::FileName, xml};
use obsr_storage_client::buildinfo::MAX_UPLOAD_BYTES;
use serde::Deserialize;
use tonic::Status;

use crate::sources::recipe_format;

const NEWC_MAGIC: &[u8; 6] = b"070701";
const HEADER_BYTES: usize = 110;
const TRAILER: &str = "TRAILER!!!";
const MODE_TYPE: u32 = 0o170000;
const MODE_REGULAR: u32 = 0o100000;
const MAX_MEMBERS: usize = 1024;
const MAX_BASENAME_BYTES: usize = 255;
// newc permits extra NULs in the name field for alignment.
const MAX_NAME_FIELD_BYTES: usize = 4096;

#[derive(Debug)]
pub(crate) struct Upload<'input> {
    pub(crate) format: RepositoryFormat,
    pub(crate) filename: FileName,
    pub(crate) recipe: &'input [u8],
    pub(crate) files: BTreeMap<FileName, &'input [u8]>,
}

impl<'input> Upload<'input> {
    pub(crate) fn parse(bytes: &'input [u8], configured: RepositoryFormat) -> Result<Self, Status> {
        if bytes.len() > MAX_UPLOAD_BYTES {
            return Err(Status::invalid_argument("buildinfo upload is too large"));
        }
        if !bytes.starts_with(NEWC_MAGIC) {
            if bytes.is_empty() {
                return Err(no_recipe());
            }
            let filename = match configured {
                RepositoryFormat::Rpm => "build.spec",
                RepositoryFormat::Debian => "build.dsc",
                RepositoryFormat::Arch => "PKGBUILD",
                RepositoryFormat::Apk => "APKBUILD",
            };
            return Ok(Self {
                format: configured,
                filename: filename.parse().expect("static recipe filename is valid"),
                recipe: bytes,
                files: BTreeMap::new(),
            });
        }

        let mut archive = Archive(bytes);
        let mut files = BTreeMap::new();
        let mut recipe_name = None;
        while let Some(member) = archive.next()? {
            if files.len() == MAX_MEMBERS {
                return Err(invalid_archive("too many members"));
            }
            let name: FileName = member
                .name
                .parse()
                .map_err(|_| invalid_archive("invalid member filename"))?;
            if files.insert(name, member.data).is_some() {
                return Err(invalid_archive(format_args!(
                    "duplicate member {}",
                    member.name
                )));
            }
            if !matches!(member.name, "deps" | "buildenv" | "_service") {
                recipe_name.get_or_insert(member.name);
            }
        }
        if files.contains_key("buildenv") {
            return Err(Status::invalid_argument("buildenv is not supported yet"));
        }
        if let Some(service) = files.get("_service") {
            check_services(service)?;
        }
        let name = recipe_name.ok_or_else(no_recipe)?;
        let format = RecipeType::from_recipe_name(name.as_bytes())
            .and_then(recipe_format)
            .ok_or_else(|| Status::invalid_argument("unsupported build recipe type"))?;
        if format != configured && [format, configured].contains(&RepositoryFormat::Apk) {
            return Err(Status::invalid_argument(format!(
                "recipe type '{}' does not match repository type '{}'",
                format.recipe(),
                configured.recipe()
            )));
        }
        let (filename, &recipe) = files
            .get_key_value(name)
            .expect("selected member was inserted into files");
        Ok(Self {
            format,
            filename: filename.clone(),
            recipe,
            files,
        })
    }
}

#[derive(Deserialize)]
struct Services {
    #[serde(rename = "service", default)]
    services: Vec<Service>,
}

#[derive(Deserialize)]
struct Service {
    #[serde(rename = "@mode")]
    mode: Option<String>,
}

fn check_services(bytes: &[u8]) -> Result<(), Status> {
    let text =
        str::from_utf8(bytes).map_err(|_| Status::invalid_argument("invalid _service XML"))?;
    let services: Services =
        xml::from_str(text).map_err(|_| Status::invalid_argument("invalid _service XML"))?;
    if services
        .services
        .iter()
        .any(|service| service.mode.as_deref() == Some("buildtime"))
    {
        return Err(Status::invalid_argument(
            "buildtime source services are not supported yet",
        ));
    }
    Ok(())
}

struct Archive<'input>(&'input [u8]);

struct Member<'input> {
    name: &'input str,
    data: &'input [u8],
}

impl<'input> Archive<'input> {
    fn next(&mut self) -> Result<Option<Member<'input>>, Status> {
        let header = self.take(HEADER_BYTES)?;
        if !header.starts_with(NEWC_MAGIC) {
            return Err(invalid_archive("expected newc magic 070701"));
        }
        let mut fields = [0u32; 13];
        for (field, bytes) in fields
            .iter_mut()
            .zip(header[NEWC_MAGIC.len()..].as_chunks::<8>().0)
        {
            *field = bytes
                .iter()
                .try_fold(0, |value, &byte| {
                    Some((value << 4) | char::from(byte).to_digit(16)?)
                })
                .ok_or_else(|| invalid_archive("non-hexadecimal header field"))?;
        }
        let [_, mode, _, _, _, _, size, _, _, _, _, namesize, check] = fields;
        if check != 0 {
            return Err(invalid_archive("non-zero newc checksum field"));
        }
        let namesize = namesize as usize;
        if !(1..=MAX_NAME_FIELD_BYTES).contains(&namesize) {
            return Err(invalid_archive("invalid name field length"));
        }
        let name_field = self.take(namesize)?;
        let end = name_field
            .iter()
            .position(|&byte| byte == 0)
            .ok_or_else(|| invalid_archive("unterminated member name"))?;
        if name_field[end..].iter().any(|&byte| byte != 0) {
            return Err(invalid_archive("invalid member filename"));
        }
        self.padding(HEADER_BYTES + namesize)?;
        let name = str::from_utf8(&name_field[..end])
            .map_err(|_| invalid_archive("invalid member filename"))?;
        if name == TRAILER {
            if size != 0 {
                return Err(invalid_archive("trailer has a data payload"));
            }
            if self.0.iter().any(|&byte| byte != 0) {
                return Err(invalid_archive("unexpected data after trailer"));
            }
            return Ok(None);
        }
        if mode & MODE_TYPE != MODE_REGULAR {
            return Err(invalid_archive("member is not a regular file"));
        }
        if name.len() > MAX_BASENAME_BYTES {
            return Err(invalid_archive("member filename is too long"));
        }
        let size = size as usize;
        let data = self.take(size)?;
        self.padding(size)?;
        Ok(Some(Member { name, data }))
    }

    fn take(&mut self, len: usize) -> Result<&'input [u8], Status> {
        let (data, remaining) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| invalid_archive("truncated archive or missing trailer"))?;
        self.0 = remaining;
        Ok(data)
    }

    fn padding(&mut self, len: usize) -> Result<(), Status> {
        if self.take((4 - len % 4) % 4)?.iter().any(|&byte| byte != 0) {
            return Err(invalid_archive("non-zero alignment padding"));
        }
        Ok(())
    }
}

fn no_recipe() -> Status {
    Status::invalid_argument("no build recipe file found")
}

fn invalid_archive(detail: impl Display) -> Status {
    Status::invalid_argument(format!("invalid cpio archive: {detail}"))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use tonic::Code;

    use super::*;

    fn member(bytes: &mut Vec<u8>, name: &str, mode: u32, data: &[u8]) {
        let mut header = String::from("070701");
        for field in [
            0,
            mode,
            0,
            0,
            0, // osc's writer emits nlink=0.
            0,
            u32::try_from(data.len()).expect("test payload fits a newc field"),
            0,
            0,
            0,
            0,
            u32::try_from(name.len() + 1).expect("test name fits a newc field"),
            0,
        ] {
            write!(header, "{field:08X}").expect("format a newc header field");
        }
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(0);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }

    fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (name, data) in members {
            member(&mut bytes, name, MODE_REGULAR | 0o644, data);
        }
        member(&mut bytes, TRAILER, 0, b"");
        bytes
    }

    fn rejected(bytes: &[u8], message: &str) {
        let error = Upload::parse(bytes, RepositoryFormat::Rpm)
            .expect_err("invalid upload must be rejected");
        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(error.message(), message);
    }

    #[test]
    fn recipe_follows_archive_order_and_overrides_project_type() {
        let mut bytes = archive(&[
            ("deps", b"local-deps"),
            ("_service:gen:PKGBUILD", b"first"),
            ("A.spec", b"second"),
            ("_service", b"<services><service mode='manual'/></services>"),
        ]);
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        let upload = Upload::parse(&bytes, RepositoryFormat::Debian)
            .expect("cpio classifies its first recipe");
        assert_eq!(upload.format, RepositoryFormat::Arch);
        assert_eq!(upload.filename.as_str(), "_service:gen:PKGBUILD");
        assert_eq!(upload.recipe, b"first");
        assert_eq!(
            upload.files.get("deps").copied(),
            Some(b"local-deps".as_slice())
        );
    }

    #[test]
    fn plain_recipe_uses_project_type() {
        let bytes = b"Source: example\n";
        let upload = Upload::parse(bytes, RepositoryFormat::Debian).expect("raw Debian control");
        assert_eq!(upload.format, RepositoryFormat::Debian);
        assert_eq!(upload.recipe, bytes);
        rejected(b"", "no build recipe file found");
    }

    #[test]
    fn archive_accepts_flat_debian_recipes_but_not_a_tree_path() {
        for name in ["upload.dsc", "debian.control"] {
            let bytes = archive(&[(name, b"Source: example\n")]);
            let upload = Upload::parse(&bytes, RepositoryFormat::Rpm)
                .expect("flat Debian recipe names are valid");
            assert_eq!(upload.format, RepositoryFormat::Debian);
            assert_eq!(upload.filename.as_str(), name);
        }
        rejected(
            &archive(&[("debian/control", b"Source: example\n")]),
            "invalid cpio archive: invalid member filename",
        );
    }

    #[test]
    fn apkbuild_upload_requires_an_apk_repository() {
        let bytes = b"pkgname=demo\npkgver=1\npkgrel=0\n";
        let upload = Upload::parse(bytes, RepositoryFormat::Apk).expect("raw APKBUILD");
        assert_eq!(upload.filename.as_str(), "APKBUILD");
        assert_eq!(upload.recipe, bytes);
        for name in ["APKBUILD", "_service:generated:APKBUILD"] {
            let archive = archive(&[(name, bytes)]);
            let upload = Upload::parse(&archive, RepositoryFormat::Apk).expect("cpio APKBUILD");
            assert_eq!(upload.filename.as_str(), name);
            assert_eq!(upload.recipe, bytes);
            rejected(
                &archive,
                "recipe type 'apk' does not match repository type 'spec'",
            );
        }
        let other = archive(&[("PKGBUILD", b"")]);
        let error = Upload::parse(&other, RepositoryFormat::Apk).expect_err("mixed format");
        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(
            error.message(),
            "recipe type 'arch' does not match repository type 'apk'"
        );
    }

    #[test]
    fn rejects_missing_recipe_and_unsupported_members() {
        rejected(&archive(&[("deps", b"")]), "no build recipe file found");
        for first in ["README", "Dockerfile"] {
            rejected(
                &archive(&[(first, b""), ("upload.spec", b"")]),
                "unsupported build recipe type",
            );
        }
        rejected(
            &archive(&[("upload.spec", b""), ("buildenv", b"")]),
            "buildenv is not supported yet",
        );
        rejected(
            &archive(&[
                ("upload.spec", b""),
                (
                    "_service",
                    b"<services><service mode='buildtime'/></services>",
                ),
            ]),
            "buildtime source services are not supported yet",
        );
        rejected(
            &archive(&[
                ("upload.spec", b""),
                (
                    "_service",
                    b"<services><service mode='disabled'/></service>",
                ),
            ]),
            "invalid _service XML",
        );
    }

    #[test]
    fn rejects_duplicate_paths_and_non_regular_files() {
        rejected(
            &archive(&[("a.spec", b"a"), ("a.spec", b"b")]),
            "invalid cpio archive: duplicate member a.spec",
        );
        rejected(
            &archive(&[("nested/x.spec", b"")]),
            "invalid cpio archive: invalid member filename",
        );
        let mut bytes = Vec::new();
        member(&mut bytes, "link.spec", 0o120777, b"target.spec");
        member(&mut bytes, TRAILER, 0, b"");
        rejected(&bytes, "invalid cpio archive: member is not a regular file");
    }

    #[test]
    fn rejects_oversized_names_and_member_counts() {
        let name = format!("{}.spec", "a".repeat(MAX_BASENAME_BYTES));
        rejected(
            &archive(&[(&name, b"")]),
            "invalid cpio archive: member filename is too long",
        );
        let mut bytes = Vec::new();
        for index in 0..=MAX_MEMBERS {
            member(&mut bytes, &format!("{index}.spec"), MODE_REGULAR, b"");
        }
        member(&mut bytes, TRAILER, 0, b"");
        rejected(&bytes, "invalid cpio archive: too many members");
    }

    #[test]
    fn rejects_truncation_and_nonpadding_after_trailer() {
        let bytes = archive(&[("x.spec", b"data")]);
        rejected(
            &bytes[..bytes.len() - 1],
            "invalid cpio archive: truncated archive or missing trailer",
        );
        let mut bytes = bytes;
        bytes.push(b'x');
        rejected(
            &bytes,
            "invalid cpio archive: unexpected data after trailer",
        );
    }
}
