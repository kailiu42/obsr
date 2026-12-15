//! Pacman indexes for verified packages in the private publication tree.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use obsr_filestore::{PublishedFormat, PublishedKind, PublishedPath};
use obsr_model::types::Prp;

mod archive;
mod index;

// pacman and OBS repo generators accept detached signatures up to 16 KiB.
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// Writes the two long-form indexes for each participating architecture.
///
/// The inputs are already verified and routed by build architecture. The caller
/// signs the returned paths and creates their short aliases before publication.
///
/// # Errors
///
/// Fails on invalid package metadata, conflicting names, or index I/O errors.
pub(super) fn generate(
    tree: &Path,
    prp: &Prp,
    packages: BTreeMap<String, Vec<PathBuf>>,
) -> Result<Vec<PathBuf>> {
    let name = match prp.repository().as_str() {
        "standard" => prp.project().to_string(),
        repo => format!("{}_{repo}", prp.project()),
    }
    .replace(':', "_");
    let db_name = format!("{name}.db.tar.gz");
    let files_name = format!("{name}.files.tar.gz");

    let mut indexes = Vec::with_capacity(packages.len() * 2);
    for (directory, mut paths) in packages {
        let dir = Path::new(&directory);
        ensure!(
            dir.file_name() == Some(OsStr::new(&directory)),
            "invalid Arch index directory {directory:?}"
        );
        prepare_directory(&tree.join(dir))
            .with_context(|| format!("preparing Arch index directory {directory}"))?;
        let db = dir.join(&db_name);
        let files = dir.join(&files_name);
        let mut output = index::Indexes::create(&tree.join(&db), &tree.join(&files))?;

        paths.sort_unstable();
        for relative in paths {
            add_package(tree, dir, &relative, &mut output)
                .with_context(|| format!("indexing Arch package {}", relative.display()))?;
        }
        output
            .finish()
            .with_context(|| format!("finishing Arch indexes for {directory}"))?;
        indexes.extend([db, files]);
    }
    Ok(indexes)
}

fn prepare_directory(path: &Path) -> Result<()> {
    // This directory is in the caller's private tree, not the download root.
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(metadata.is_dir(), "architecture path is not a directory"),
        Err(err) if err.kind() == ErrorKind::NotFound => fs::create_dir(path)?,
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn add_package(
    tree: &Path,
    dir: &Path,
    relative: &Path,
    output: &mut index::Indexes,
) -> Result<()> {
    ensure!(
        relative.parent() == Some(dir),
        "package path is not directly under its architecture directory"
    );
    let filename = relative
        .file_name()
        .and_then(OsStr::to_str)
        .context("package path has no UTF-8 filename")?;
    ensure!(
        matches!(
            PublishedPath::classify(PublishedFormat::Arch, filename),
            Some(PublishedKind::Package | PublishedKind::SourceOrDebug)
        ),
        "not an Arch package filename"
    );

    let path = tree.join(relative);
    let signature = path.with_added_extension("sig");
    let signature =
        read_signature(&signature).with_context(|| format!("reading {}", signature.display()))?;
    output.add(filename, &archive::read(&path)?, &signature)
}

fn read_signature(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(metadata.is_file(), "signature is not a regular file");
    ensure!(
        (1..=MAX_SIGNATURE_BYTES as u64).contains(&metadata.len()),
        "invalid package signature size"
    );
    let mut signature = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?
        .take(MAX_SIGNATURE_BYTES as u64 + 1)
        .read_to_end(&mut signature)?;
    ensure!(
        (1..=MAX_SIGNATURE_BYTES).contains(&signature.len()),
        "invalid package signature size"
    );
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    use flate2::{Compression, read::GzDecoder, write::GzEncoder};
    use md5::Md5;
    use sha2::{Digest, Sha256};
    use tar::{Archive, Builder, EntryType, Header};

    const SIGNATURE: &[u8] = &[0x91, 0x01, 0x00, 0xff];
    const INFO: &str = "\
pkgname = tool-extra
pkgbase = tool
pkgver = 2:1.0-4
pkgdesc = A tool with extras
arch = any
size = 42
builddate = 1234
license = MIT
license = Apache-2.0
depend = libc>=1
optdepend = helper: adds = support
xdata = pkgtype=pkg
";
    const FIRST: &str = "x86_64/a-1-1-any.pkg.tar.gz";
    const SECOND: &str = "x86_64/z-1-1-x86_64.pkg.tar.gz";

    fn write_package(tree: &Path, relative: &str, info: &str) -> Result<()> {
        let path = tree.join(relative);
        fs::create_dir_all(path.parent().context("missing test directory")?)?;
        let encoder = GzEncoder::new(File::create(&path)?, Compression::fast());
        let mut tar = Builder::new(encoder);
        for (path, kind, bytes) in [
            (".PKGINFO", EntryType::Regular, info.as_bytes()),
            (".BUILDINFO", EntryType::Regular, b"format = 2\n"),
            ("usr/bin/tool", EntryType::Regular, b"payload"),
            ("usr/bin/", EntryType::Directory, b""),
            ("usr/", EntryType::Directory, b""),
        ] {
            let mut header = Header::new_gnu();
            header.set_mode(0o755);
            header.set_entry_type(kind);
            header.set_size(bytes.len() as u64);
            tar.append_data(&mut header, path, bytes)?;
        }
        tar.into_inner()?.finish()?;
        fs::write(tree.join(format!("{relative}.sig")), SIGNATURE)?;
        Ok(())
    }

    fn read_index(path: &Path) -> Result<BTreeMap<String, String>> {
        let mut index = Archive::new(GzDecoder::new(File::open(path)?));
        let mut entries = BTreeMap::new();
        for entry in index.entries()? {
            let mut entry = entry?;
            let path = entry
                .path()?
                .into_owned()
                .into_os_string()
                .into_string()
                .expect("index path is UTF-8");
            let mut contents = String::new();
            entry.read_to_string(&mut contents)?;
            assert!(
                entries.insert(path, contents).is_none(),
                "duplicate index entry"
            );
        }
        Ok(entries)
    }

    #[test]
    fn indexes_use_package_metadata_and_are_stable_across_input_order() -> Result<()> {
        let first = tempfile::tempdir()?;
        let second = tempfile::tempdir()?;
        let prp = "home:alice/custom".parse()?;
        for dir in [&first, &second] {
            write_package(dir.path(), FIRST, INFO)?;
            write_package(
                dir.path(),
                SECOND,
                "pkgname = z\npkgver = 1-1\narch = x86_64\nsize = 12\n",
            )?;
        }
        let generate_indexes = |tree: &Path, ordered: [&str; 2]| {
            generate(
                tree,
                &prp,
                BTreeMap::from([
                    ("i686".to_owned(), Vec::new()),
                    ("x86_64".to_owned(), ordered.map(PathBuf::from).into()),
                ]),
            )
        };
        let indexes = generate_indexes(first.path(), [SECOND, FIRST])?;
        generate_indexes(second.path(), [FIRST, SECOND])?;
        let db = "x86_64/home_alice_custom.db.tar.gz";
        let files = "x86_64/home_alice_custom.files.tar.gz";
        assert_eq!(
            indexes,
            [
                "i686/home_alice_custom.db.tar.gz",
                "i686/home_alice_custom.files.tar.gz",
                db,
                files,
            ]
            .map(PathBuf::from)
        );
        for index in &indexes {
            assert_eq!(
                fs::read(first.path().join(index))?,
                fs::read(second.path().join(index))?
            );
        }
        for index in &indexes[..2] {
            assert!(read_index(&first.path().join(index))?.is_empty());
        }

        let db = read_index(&first.path().join(db))?;
        let files = read_index(&first.path().join(files))?;
        let desc_path = "tool-extra-2:1.0-4/desc";
        let desc = &db[desc_path];
        assert_eq!(desc, &files[desc_path]);
        assert_eq!(db.len(), 2);
        assert!(!db.contains_key("tool-extra-2:1.0-4/files"));
        assert_eq!(
            files["tool-extra-2:1.0-4/files"],
            "%FILES%\nusr/\nusr/bin/\nusr/bin/tool\n\n"
        );
        for section in [
            "%FILENAME%\na-1-1-any.pkg.tar.gz\n\n",
            "%NAME%\ntool-extra\n\n",
            "%BASE%\ntool\n\n",
            "%VERSION%\n2:1.0-4\n\n",
            "%DESC%\nA tool with extras\n\n",
            "%ARCH%\nany\n\n",
            "%ISIZE%\n42\n\n",
            "%BUILDDATE%\n1234\n\n",
            "%LICENSE%\nMIT\nApache-2.0\n\n",
            "%DEPENDS%\nlibc>=1\n\n",
            "%OPTDEPENDS%\nhelper: adds = support\n\n",
            "%PGPSIG%\nkQEA/w==\n\n",
        ] {
            assert!(desc.contains(section), "missing section {section:?}");
        }
        let package = fs::read(first.path().join(FIRST))?;
        assert!(desc.contains(&format!("%CSIZE%\n{}\n\n", package.len())));
        assert!(desc.contains(&format!(
            "%SHA256SUM%\n{}\n\n",
            hex::encode(Sha256::digest(&package))
        )));
        assert!(desc.contains(&format!(
            "%MD5SUM%\n{}\n\n",
            hex::encode(Md5::digest(&package))
        )));
        Ok(())
    }

    #[test]
    fn different_versions_of_one_name_cannot_share_an_index() -> Result<()> {
        let tree = tempfile::tempdir()?;
        write_package(tree.path(), FIRST, INFO)?;
        write_package(tree.path(), SECOND, &INFO.replace("2:1.0-4", "2:1.1-1"))?;
        let err = generate(
            tree.path(),
            &"repo/standard".parse()?,
            BTreeMap::from([("x86_64".to_owned(), vec![FIRST.into(), SECOND.into()])]),
        )
        .expect_err("pacman indexes packages by name, not name and version");
        assert!(format!("{err:#}").contains("duplicate Arch package name"));
        Ok(())
    }

    #[test]
    fn signature_size_is_bounded() -> Result<()> {
        let tree = tempfile::tempdir()?;
        write_package(tree.path(), FIRST, INFO)?;
        fs::write(
            tree.path().join(format!("{FIRST}.sig")),
            vec![1; MAX_SIGNATURE_BYTES + 1],
        )?;
        let err = generate(
            tree.path(),
            &"repo/standard".parse()?,
            BTreeMap::from([("x86_64".to_owned(), vec![FIRST.into()])]),
        )
        .expect_err("oversized package signature must not be embedded");
        assert!(format!("{err:#}").contains("invalid package signature size"));
        Ok(())
    }
}
